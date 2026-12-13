"""Causal selection controls; inert sources and temporary real Git only."""
import ast
import importlib.util
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil
import shlex
import unittest
from unittest import mock
from agent_tools import affected_agent_tests as selector
from agent_tools import agent_ci_evidence

class DependencySelectionTests(unittest.TestCase):
    def sources(self):
        return {'agent_tools/leaf.py':'value=1', 'agent_tools/adapter.py':'from . import leaf',
                'agent_tools/other.py':'value=2', 'agent_tools/tests/test_adapter.py':'from agent_tools import adapter',
                'agent_tools/tests/test_other.py':'from agent_tools import other', 'Feature.kt':None}
    def plan(self, changed, additions=None, **options):
        return selector.select_from_sources(self.sources() | (additions or {}), changed, **options)
    def test_reviewed_frozen_transport_package_context_is_finite(self):
        root=Path(__file__).resolve().parents[2]
        for name in ('ssh_transport.before-reviewed74.py.gz','ssh_transport.checkpoint74.py.gz'):
            with self.subTest(name=name):
                path='agent_tools/tests/fixtures/ssh_direct_ended_v1/'+name
                source=gzip.decompress((root/path).read_bytes()).decode()
                inventory={path,'agent_tools/ssh_connection_session.py','agent_tools/ssh_channel_selection.py','agent_tools/unrelated.py'}
                edges=selector.dependencies(path,source,inventory)
                self.assertIn('agent_tools/ssh_connection_session.py',edges)
                self.assertNotIn('agent_tools/unrelated.py',edges)
    def test_literal_self_import_is_bounded(self):
        sources=self.sources()|{'agent_tools/tests/test_self.py':"__import__('agent_tools.tests.test_self',fromlist=['VALUE'])"}
        self.assertEqual(('agent_tools.tests.test_adapter',),selector.select_from_sources(sources,{'agent_tools/leaf.py'}).modules)
    def test_product_only(self):
        self.assertEqual((), self.plan(['Feature.kt']).modules)
    def test_docs_and_metadata_only(self):
        self.assertEqual((), self.plan(['agent_docs/development.md','AGENTS.md','docs/CHANGELOG.md','gradle.properties']).modules)
    def test_transitive_consumer_only(self):
        self.assertEqual(('agent_tools.tests.test_adapter',), self.plan(['agent_tools/leaf.py']).modules)
    def test_literal_fixture_path_dependency(self):
        additions={'agent_tools/tests/fixtures/frozen.py.gz':None,
                   'agent_tools/tests/test_pin.py':"from pathlib import Path\np=Path(__file__).parent/'fixtures/frozen.py.gz'"}
        self.assertEqual(('agent_tools.tests.test_pin',), self.plan(['agent_tools/tests/fixtures/frozen.py.gz'],additions).modules)
    def test_named_fixture_directory_selects_its_test(self):
        additions={'agent_tools/tests/fixtures/windows_family/before.source':None,'agent_tools/tests/fixtures/windows_family/provenance.json':None,
                   'agent_tools/tests/test_family.py':"from pathlib import Path\nFIXTURE=Path(__file__).parent/'fixtures'/'windows_family'"}
        for changed in ('agent_tools/tests/fixtures/windows_family/before.source','agent_tools/tests/fixtures/windows_family/provenance.json'):
            with self.subTest(changed=changed):
                self.assertEqual(('agent_tools.tests.test_family',),self.plan([changed],additions).modules)
    def test_bare_file_names_and_comments_name_nothing(self):
        # A shared name such as before.source or provenance.json, a comment and an
        # identifier are not dependencies: the old token scan linked them all.
        additions={'agent_tools/tests/fixtures/a/before.source':None,'agent_tools/tests/fixtures/b/before.source':None,
                   'agent_tools/tests/test_a.py':"from pathlib import Path\nA=Path(__file__).parent/'fixtures/a'/'before.source'",
                   'agent_tools/tests/test_b.py':"# see agent_tools/leaf.py and fixtures/a\nleaf=1\nNAME='before.source'"}
        self.assertEqual(('agent_tools.tests.test_a',),self.plan(['agent_tools/tests/fixtures/a/before.source'],additions).modules)
        self.assertEqual(('agent_tools.tests.test_adapter',),self.plan(['agent_tools/leaf.py'],additions).modules)
    def test_computed_fixture_resource_read_uses_its_declaration(self):
        text="from pathlib import Path\nROOT=Path(__file__).parent/'fixtures'\ndef read(name):\n return (ROOT/(name+'.json')).read_text()"
        with mock.patch.dict(selector.REVIEWED_DYNAMIC_DEPENDENCIES,{'agent_tools/tests/test_computed.py':{'scopes':['agent_tools/tests/fixtures/shared.json']}}):
            self.assertEqual(('agent_tools.tests.test_computed','agent_tools.tests.test_literal'),self.plan(['agent_tools/tests/fixtures/shared.json'],
              {'agent_tools/tests/fixtures/shared.json':None,'agent_tools/tests/test_computed.py':text,'agent_tools/tests/test_literal.py':"filename='fixtures/shared.json'"}).modules)
    def test_fixture_transitive_dependency(self):
        self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_fixture'), self.plan(['agent_tools/leaf.py'],
          {'agent_tools/tests/fixtures/family.py':'from agent_tools import leaf', 'agent_tools/tests/test_fixture.py':'from agent_tools.tests.fixtures import family'}).modules)
    def test_literal_dynamic_loader(self):
        self.assertIn('agent_tools.tests.test_loader', self.plan(['agent_tools/leaf.py'],
          {'agent_tools/tests/test_loader.py':"import importlib.util\nfrom pathlib import Path\np=Path('agent_tools/leaf.py')\nmodule=importlib.util.spec_from_file_location('loaded',p)"}).modules)
        self.assertIn('agent_tools.tests.test_named', self.plan(['agent_tools/leaf.py'],
          {'agent_tools/tests/test_named.py':"import importlib\nmodule=importlib.import_module('agent_tools.leaf')"}).modules)
    def test_computed_dispatch_is_left_to_recorded_footprints(self):
        additions={'agent_tools/dispatcher.py':"import importlib\ndef load(name):\n return importlib.import_module('agent_tools.'+name)",
                   'agent_tools/tests/test_dispatch.py':'from agent_tools import dispatcher'}
        self.assertEqual(('agent_tools.tests.test_adapter',),self.plan(['agent_tools/leaf.py'],additions).modules)
        footprints={'schemaVersion':1,'sourceCommit':'a'*40,'edges':{'agent_tools/tests/test_dispatch.py':['agent_tools/leaf.py']},'directories':{}}
        selection=self.plan(['agent_tools/leaf.py'],additions,footprints=footprints)
        self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_dispatch'),selection.modules)
        self.assertEqual('a'*40,selection.footprint_commit)
    def test_recorded_module_reads_reach_every_importing_test(self):
        # leaf reads its data file while it is imported; both importers select.
        additions={'agent_tools/data.json':None,'agent_tools/tests/test_leaf_direct.py':'from agent_tools import leaf'}
        footprints={'schemaVersion':1,'edges':{'agent_tools/leaf.py':['agent_tools/data.json'],'agent_tools/gone.py':['agent_tools/data.json']}}
        self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_leaf_direct'),
                         self.plan(['agent_tools/data.json'],additions,footprints=footprints).modules)
        self.assertEqual((),self.plan(['agent_tools/data.json'],additions).modules)
    def test_listed_directory_selects_only_on_added_or_removed_children(self):
        additions={'agent_tools/tests/fixtures/set/one.json':None,'agent_tools/tests/test_lister.py':'pass'}
        footprints={'schemaVersion':1,'edges':{},'directories':{'agent_tools/tests/test_lister.py':['agent_tools/tests/fixtures/set']}}
        changed=['agent_tools/tests/fixtures/set/one.json']
        self.assertEqual((),self.plan(changed,additions,footprints=footprints).modules)
        self.assertEqual(('agent_tools.tests.test_lister',),self.plan(changed,additions,footprints=footprints,structural=frozenset(changed)).modules)
    def test_production_function_import_is_left_to_footprints(self):
        additions={'agent_tools/router.py':'def route():\n from agent_tools import leaf\n return leaf.value',
                   'agent_tools/tests/test_router.py':'from agent_tools import router',
                   'agent_tools/tests/test_lazy.py':'def test_body():\n from agent_tools import leaf'}
        self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_lazy'),self.plan(['agent_tools/leaf.py'],additions).modules)
        footprints={'schemaVersion':1,'edges':{'agent_tools/router.py':['agent_tools/leaf.py']}}
        self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_lazy','agent_tools.tests.test_router'),
                         self.plan(['agent_tools/leaf.py'],additions,footprints=footprints).modules)
    def test_unconsumed_agent_change_is_reported_not_refused(self):
        selection=self.plan(['agent_tools/new.py'], {'agent_tools/new.py':'x=1'})
        self.assertEqual((),selection.modules)
        self.assertEqual(('agent_tools/new.py',),selection.unconsumed)
        self.assertEqual(['agent_tools/new.py'],selection.as_dict()['unconsumedPaths'])
    def test_unknown_loaders_never_refuse(self):
        for text in ("import importlib.util\ndef load(path):\n return importlib.util.spec_from_file_location('x',path)",
                     "import importlib\ndef load(name):\n return importlib.import_module('json' if name=='public' else name)",
                     "from pathlib import Path\ndef read(name):\n return (Path('agent_tools/tests/fixtures')/str(name)).read_bytes()",
                     "def broken(:\n"):
            with self.subTest(text=text):
                self.assertEqual(('agent_tools.tests.test_adapter',),self.plan(['agent_tools/leaf.py'],{'agent_tools/tests/test_unknown.py':text}).modules)
    def test_requirements_select_only_real_sdk_consumers(self):
        self.assertEqual(('agent_tools.tests.test_sdk',),self.plan(['agent_tools/requirements-mcp.txt'],
          {'agent_tools/requirements-mcp.txt':None,'agent_tools/sdk.py':'import mcp','agent_tools/tests/test_sdk.py':'from agent_tools import sdk'}).modules)
    def test_applicable_close_gate_first(self):
        path='agent_tools/tests/test_ssh_connection_session_close.py';source='VALUE=1'
        # This inert source models command ordering, not the real close module.
        with mock.patch.dict(selector.REVIEWED_DYNAMIC_DEPENDENCIES,{path:{'scopes':['agent_tools/leaf.py']}}):
            selection=self.plan(['agent_tools/leaf.py'], {path:source})
        self.assertEqual(['python','-m','unittest','agent_tools.tests.test_ssh_connection_session_close'],selection.commands('python')[0])
        self.assertEqual([],self.plan(['Feature.kt']).commands('python'))
    def test_declarations_apply_by_path_without_a_source_digest(self):
        text="import importlib.util\ndef load(path):\n return importlib.util.spec_from_file_location('x',path)"
        with mock.patch.dict(selector.REVIEWED_DYNAMIC_DEPENDENCIES,{'agent_tools/tests/test_loader.py':{'scopes':['agent_tools/leaf.py']}}):
            for version in (text,text+'\n# edited loader'):
                self.assertIn('agent_tools.tests.test_loader',self.plan(['agent_tools/leaf.py'],{'agent_tools/tests/test_loader.py':version}).modules)
    def test_reviewed_literal_registry_selects_its_finite_consumers(self):
        text="import importlib\nREGISTRY=('leaf',)\ndef load(name):\n if name not in REGISTRY: raise ValueError()\n return importlib.import_module('agent_tools.'+name)"
        with mock.patch.dict(selector.REVIEWED_DYNAMIC_DEPENDENCIES,{'agent_tools/dispatcher.py':{'scopes':['@modules:REGISTRY']}}):
            additions={'agent_tools/dispatcher.py':text,'agent_tools/tests/test_dispatch.py':'from agent_tools import dispatcher'}
            self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_dispatch'),self.plan(['agent_tools/leaf.py'],additions).modules)
            self.assertEqual(('agent_tools.tests.test_other',),self.plan(['agent_tools/other.py'],additions).modules)
    def test_hub_scopes_are_never_edges(self):
        additions={'agent_tools/loader.py':'pass','agent_tools/tests/test_loader.py':'from agent_tools import loader'}
        for scope in sorted(selector.HUB_SCOPES):
            with self.subTest(scope=scope), mock.patch.dict(selector.REVIEWED_DYNAMIC_DEPENDENCIES,{'agent_tools/loader.py':{'scopes':[scope]}}):
                self.assertEqual(('agent_tools.tests.test_adapter',),self.plan(['agent_tools/leaf.py'],additions).modules)
    def test_actual_manifest_declares_no_hub_scope(self):
        hubs=sorted((path,scope) for path,row in selector.REVIEWED_DYNAMIC_DEPENDENCIES.items() for scope in row['scopes'] if scope in selector.HUB_SCOPES)
        self.assertEqual([],hubs)
    def test_reviewed_current_and_previous_sources_keep_both_consumers(self):
        current='from agent_tools import leaf';previous='from agent_tools import other'
        path='agent_tools/tests/test_versioned.py'
        self.assertEqual(('agent_tools.tests.test_other','agent_tools.tests.test_versioned'),
            self.plan(['agent_tools/other.py'],{path:(current,previous)}).modules)
    def test_ordinary_variable_name_is_not_a_module_dependency(self):
        self.assertEqual(('agent_tools.tests.test_adapter',),self.plan(['agent_tools/leaf.py'],{'agent_tools/tests/test_other.py':'leaf=3'}).modules)
    def test_compressed_frozen_source_dependencies(self):
        raw=gzip.compress(b'from agent_tools import leaf')
        text=selector.read_source('agent_tools/tests/fixtures/frozen.py.gz',raw)
        self.assertEqual(('agent_tools.tests.test_adapter','agent_tools.tests.test_frozen'),self.plan(['agent_tools/leaf.py'],
          {'agent_tools/tests/fixtures/frozen.py.gz':text,'agent_tools/tests/test_frozen.py':"path='fixtures/frozen.py.gz'"}).modules)


class HubEdgeCausalTests(unittest.TestCase):
    """TEST-001: the preserved pre-change selector linked every tool to hundreds of suites."""
    FIXTURE = Path(__file__).parent/'fixtures'/'selector_hub_edges'

    def load(self, before):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);folder=Path(temporary.name)
        manifest={'schemaVersion':1,'nonPythonResources':{},'loaders':{}}
        if before:
            raw=(self.FIXTURE/'affected_agent_tests.before.source').read_bytes()
            provenance=json.loads((self.FIXTURE/'provenance.json').read_bytes())
            self.assertEqual(provenance['sha256'],hashlib.sha256(raw).hexdigest())
        else:
            raw=Path(selector.__file__).read_bytes()
        server="import importlib\n_VM_NATIVE_ADAPTERS=('readiness_alpha',)\ndef _agent_module(name):\n return importlib.import_module('agent_tools.'+name)\n"
        loader="import importlib.util\ndef adapter(directory,name):\n return importlib.util.spec_from_file_location(name,directory/(name+'.py'))\n"
        self.sources={'agent_tools/mcp_server.py':server,'agent_tools/source_module_loader.py':loader,
                      'agent_tools/readiness_alpha.py':'VALUE=1','agent_tools/windows_tool.py':'VALUE=2',
                      'agent_tools/tests/test_server.py':'from agent_tools import mcp_server',
                      'agent_tools/tests/test_loader.py':'from agent_tools import source_module_loader',
                      'agent_tools/tests/test_alpha.py':'from agent_tools import readiness_alpha',
                      'agent_tools/tests/test_windows_tool.py':'from agent_tools import windows_tool',
                      'agent_tools/tests/test_comment.py':"# Unlike windows_tool.py this suite reads nothing.\nVALUE='notes'"}
        manifest['loaders']={'agent_tools/mcp_server.py':{'reason':'r','scopes':['@modules:_VM_NATIVE_ADAPTERS']},
                             'agent_tools/source_module_loader.py':{'reason':'r','scopes':['agent_tools/','scripts/']}}
        if before:
            # The preserved selector's schema bound each declaration to reviewed source digests.
            manifest['loaders']['agent_tools/mcp_server.py']['sourceSha256']=[hashlib.sha256(server.encode()).hexdigest()]
            manifest['loaders']['agent_tools/source_module_loader.py']['sourceSha256']=[hashlib.sha256(loader.encode()).hexdigest()]
        else:
            manifest={'schemaVersion':2,'loaders':manifest['loaders']}
        (folder/'affected_agent_test_dependencies.json').write_text(json.dumps(manifest))
        path=folder/'affected_agent_tests.py';path.write_bytes(raw)
        name='selector_hub_edges_'+('before' if before else 'current')
        spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
        sys.modules[name]=module;self.addCleanup(sys.modules.pop,name,None);spec.loader.exec_module(module)
        return module

    def assert_precise(self, module):
        self.assertEqual(('agent_tools.tests.test_windows_tool',),module.select_from_sources(self.sources,{'agent_tools/windows_tool.py'}).modules)
        self.assertEqual(('agent_tools.tests.test_alpha',),module.select_from_sources(self.sources,{'agent_tools/readiness_alpha.py'}).modules)

    def test_preserved_selector_hubs_RED_current_precise_GREEN(self):
        with self.assertRaises(AssertionError):
            self.assert_precise(self.load(before=True))
        self.assert_precise(self.load(before=False))


class RepairDeclarationTests(unittest.TestCase):
    """Exercise the real reviewed loader inputs, without importing their code."""
    def setUp(self):
        self.root=Path(__file__).resolve().parents[2]
        self.fixture='agent_tools/tests/fixtures/ssh_direct_ended_v1/reviewed_optimizer/'
        provenance=json.loads((self.root/(self.fixture+'provenance.json')).read_text(encoding='utf-8'))
        self.graph={self.fixture+row['path'] for row in provenance['sources']}
        for row in provenance['sources']:
            self.assertEqual(row['sourceSha256'],hashlib.sha256((self.root/(self.fixture+row['path'])).read_bytes()).hexdigest())
        self.graph.add(self.fixture+'provenance.json')

    def assert_reviewed(self,path,required):
        source=(self.root/path).read_text(encoding='utf-8')
        unrelated='agent_tools/selector_repair_unrelated.py'
        inventory={path,unrelated,*required}
        declaration=selector.REVIEWED_DYNAMIC_DEPENDENCIES.get(path,{})
        for scope in declaration.get('scopes',()):
            if scope.endswith('/'):
                inventory.update(str(item.relative_to(self.root)) for item in (self.root/scope).iterdir() if item.is_file())
            elif not scope.startswith('@'):
                inventory.add(scope)
        edges=selector.dependencies(path,source,inventory)
        self.assertLessEqual(set(required)-{path},edges)
        self.assertNotIn(unrelated,edges)

    def test_current_linux_worker_review_remains_finite(self):
        self.assert_reviewed('agent_tools/linux_deb_arch_guest_prepare_remote.py',
            {'scripts/fixture_environment.py','agent_tools/linux_deb_arch_guest_prepare.py'})

    def test_frozen_mcp_role_consumes_only_reviewed_graph(self):
        # This MCP file is a held/hash-checked historical role, never the current
        # executable server. Its finite graph must not use today's dispatcher.
        self.assert_reviewed(self.fixture+'mcp_server.py',self.graph)

    def test_core_cache_counterfactual_has_reviewed_repository_inputs(self):
        self.assert_reviewed('agent_tools/tests/test_mcp_core_source.py',
            {'agent_tools/mcp_server.py',
             'agent_tools/tests/fixtures/source_loader_lifetime/core_imports.before.source',
             'agent_tools/tests/fixtures/source_loader_lifetime/core_imports.provenance.json'})

    def test_historical_inventory_has_complete_frozen_source_inputs(self):
        self.assert_reviewed('agent_tools/tests/test_ssh_direct_ended_inventory_successor.py',self.graph|
            {'agent_tools/tests/fixtures/ssh_direct_inventory_diagnostic/direct_before.py',
             'agent_tools/tests/fixtures/ssh_direct_inventory_diagnostic/fresh_before.py'})

    def test_historical_transition_has_complete_frozen_source_inputs(self):
        self.assert_reviewed('agent_tools/tests/test_ssh_direct_ended_source_transition.py',self.graph)

    def test_physical_recovery_counterfactual_has_finite_repository_inputs(self):
        self.assert_reviewed('agent_tools/tests/test_recovery_route_source_custody.py',
            {'agent_tools/'+name for name in (
                'mcp_server.py','docs_assistant.py','local_build_environment.py',
                'managed_check_lease.py','check_output_retention.py',
                'windows_vm_setup_policy.py','native_workflow_policy.py',
                'affected_agent_tests.py','affected_agent_test_dependencies.json',
                'agent_test_runner.py','native_review_source_closure.py','source_module_loader.py',
                'windows_source_custody.py',
                'tests/fixtures/cached_recovery_source/before.json',
                'tests/fixtures/cached_recovery_source/provenance.json')})

    def test_terminal_closing_counterfactual_has_finite_repository_inputs(self):
        fixture='agent_tools/tests/fixtures/source_terminal_closing/'
        self.assert_reviewed('agent_tools/tests/test_source_terminal_closing.py',
            {fixture+'ssh_fresh_nested_channel.py.before.source',
             fixture+'ssh_source_file_stage.py.before.source',fixture+'provenance.json'})

    def test_automatic_program_counterfactual_has_finite_repository_inputs(self):
        fixture='agent_tools/tests/fixtures/ssh_automatic_program/'
        self.assert_reviewed('agent_tools/tests/test_ssh_automatic_program.py',
            {'agent_tools/ssh_transport.py','agent_tools/ssh_transfer.py',
             'agent_tools/ssh_automatic_program.py','agent_tools/native_review_source_closure.py',
             'agent_tools/mcp_server.py','agent_tools/docs_assistant.py',
             'agent_tools/local_build_environment.py','agent_tools/managed_check_lease.py',
             'agent_tools/check_output_retention.py','agent_tools/windows_vm_setup_policy.py',
             'agent_tools/native_workflow_policy.py','agent_tools/source_module_loader.py',
             'agent_tools/windows_source_custody.py','agent_tools/affected_agent_tests.py',
             'agent_tools/affected_agent_test_dependencies.json','agent_tools/agent_test_runner.py'}|
            {fixture+name for name in ('provenance.json','ssh_transfer.py.before.source',
                'ssh_transport.py.before.source','stage_failure.before.source',
                'residual_args.before.source','residual_transport.before.source',
                'custody_preexec.before.source')})

    def test_source_bootstrap_counterfactual_has_finite_repository_inputs(self):
        fixture='agent_tools/tests/fixtures/source_loader_bootstrap/'
        self.assert_reviewed('agent_tools/tests/test_source_loader_bootstrap.py',
            {'agent_tools/source_module_loader.py','agent_tools/native_review_source_closure.py',
             fixture+'before.source',fixture+'provenance.json'})

    def test_preserved_bootstrap_loader_has_finite_fixture_context(self):
        fixture='agent_tools/tests/fixtures/source_loader_bootstrap/'
        self.assert_reviewed(fixture+'before.source',
            {'agent_tools/native_review_source_closure.py',fixture+'provenance.json'})

    def test_preserved_automatic_transports_have_finite_import_contexts(self):
        fixture='agent_tools/tests/fixtures/ssh_automatic_program/'
        required={'agent_tools/ssh_connection_session.py','agent_tools/ssh_channel_selection.py'}
        for name in ('ssh_transport.py.before.source','residual_transport.before.source'):
            with self.subTest(name=name):
                self.assert_reviewed(fixture+name,required|
                    ({'agent_tools/ssh_automatic_program.py'} if name.startswith('residual') else set()))

    def test_native_catalogue_counterfactual_has_finite_repository_inputs(self):
        fixture='agent_tools/tests/fixtures/native_catalogue_automatic/'
        self.assert_reviewed('agent_tools/tests/test_native_catalogue_automatic.py',
            {'agent_tools/native_execution_context.py','agent_tools/native_review_source_closure.py',
             'agent_tools/ssh_automatic_program.py','agent_tools/tests/test_native_execution_context.py',
             fixture+'before.source',fixture+'provenance.json'})

    def test_preserved_native_catalogue_uses_exact_current_imports(self):
        fixture='agent_tools/tests/fixtures/native_catalogue_automatic/'
        self.assert_reviewed(fixture+'before.source',
            {'agent_tools/linux_package_fixture_build.py','agent_tools/native_artifact_reuse.py',
             'agent_tools/native_artifact_registry.py','agent_tools/native_review_source_closure.py',
             fixture+'provenance.json'})

    def test_old_resource_control_enrolls_authentic_original_host_inputs(self):
        path='agent_tools/tests/test_ssh_tmux_resource_admission.py'
        fixture='agent_tools/tests/fixtures/resource_instance/'
        # Its literal fixture path is a static edge; the sibling inputs it derives
        # from that path are recorded by its CI footprint.
        inputs={fixture+'before.source'}
        source=(self.root/path).read_text(encoding='utf-8')
        edges=selector.dependencies(path,source,{path,*inputs,'agent_tools/unrelated.py'})
        self.assertLessEqual(inputs,edges)
        self.assertNotIn('agent_tools/unrelated.py',edges)

class GitSelectionTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.git('init','-q');self.git('config','user.email','fixture@example.invalid');self.git('config','user.name','Fixture')
        self.write('agent_tools/leaf.py','value=1');self.write('agent_tools/tests/test_leaf.py','from agent_tools import leaf');self.write('Feature.kt','old')
        self.git('add','.');self.git('commit','-qm','baseline');self.base=self.git('rev-parse','HEAD').strip()
        env=mock.patch.dict(os.environ,{},clear=True);env.start();self.addCleanup(env.stop)
    def git(self,*args):
        return subprocess.check_output(['git','-C',str(self.root),*args],text=True)
    def write(self,path,text):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
    def test_missing_baseline_refuses(self):
        with self.assertRaises(selector.SelectionError):selector.select(self.root)
    def test_committed_staged_dirty_and_new(self):
        self.write('Feature.kt','commit');self.git('add','.');self.git('commit','-qm','product')
        self.write('staged.kt','staged');self.git('add','.');self.write('agent_tools/leaf.py','value=3')
        self.write('agent_tools/new.py','x=1');self.write('agent_tools/tests/test_new.py','from agent_tools import new')
        plan=selector.select(self.root,self.base)
        self.assertEqual({'Feature.kt','staged.kt','agent_tools/leaf.py','agent_tools/new.py','agent_tools/tests/test_new.py'},set(plan.changed))
        self.assertEqual(('agent_tools.tests.test_leaf','agent_tools.tests.test_new'),plan.modules)
    def test_deleted_dependency(self):
        (self.root/'agent_tools/leaf.py').unlink()
        self.assertEqual(('agent_tools.tests.test_leaf',),selector.select(self.root,self.base).modules)
    def test_rename_retains_both_paths(self):
        self.git('mv','agent_tools/leaf.py','agent_tools/renamed.py');self.write('agent_tools/tests/test_leaf.py','from agent_tools import renamed')
        plan=selector.select(self.root,self.base);self.assertEqual(('agent_tools.tests.test_leaf',),plan.modules)
        self.assertIn('agent_tools/leaf.py',plan.changed);self.assertIn('agent_tools/renamed.py',plan.changed)
    def test_deleted_test_not_executed(self):
        (self.root/'agent_tools/tests/test_leaf.py').unlink()
        self.assertEqual((),selector.select(self.root,self.base).modules)
    def test_push_event_before(self):
        self.write('Feature.kt','new');self.git('add','.');self.git('commit','-qm','one')
        self.write('agent_tools/leaf.py','value=4');self.git('add','.');self.git('commit','-qm','two')
        event=self.root/'.event.json';event.write_text(json.dumps({'before':self.base}))
        with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'push','GITHUB_EVENT_PATH':str(event)}):
            self.assertEqual(self.base,selector.select(self.root).baseline)
    def test_utf8_ci_events_ignore_windows_locale_and_keep_actual_baseline(self):
        self.write('agent_tools/leaf.py','value=4');self.git('add','.');self.git('commit','-qm','tool change')
        event=self.root/'.event.json'
        # The failed exact-SHA Windows run records this author in its head_commit.
        # Its UTF-8 contains 0x81, which is undefined in the Windows cp1252 locale.
        author='Карапсин Данила'
        original_open=Path.open
        def windows_locale_open(path,*args,**kwargs):
            if path==event and kwargs.get('encoding') in (None,'locale'):
                kwargs['encoding']='cp1252'
            return original_open(path,*args,**kwargs)
        for kind,payload in (
            ('push',{'before':self.base,'head_commit':{'author':{'name':author}}}),
            ('pull_request',{'pull_request':{'base':{'sha':self.base}},'sender':{'name':author}}),
        ):
            with self.subTest(event=kind):
                raw=json.dumps(payload,ensure_ascii=False).encode('utf-8')
                with self.assertRaises(UnicodeDecodeError):raw.decode('cp1252')
                event.write_bytes(raw)
                with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':kind,'GITHUB_EVENT_PATH':str(event)}),mock.patch.object(Path,'open',windows_locale_open):
                    plan=selector.select(self.root)
                self.assertEqual(self.base,plan.baseline)
                self.assertEqual(('agent_tools.tests.test_leaf',),plan.modules)
    def test_unavailable_ci_event_still_refuses_without_head_fallback(self):
        event=self.root/'.event.json'
        for raw in (b'\x81',b'{',b'{}'):
            with self.subTest(raw=raw):
                event.write_bytes(raw)
                with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'push','GITHUB_EVENT_PATH':str(event)}):
                    with self.assertRaisesRegex(selector.SelectionError,'CI comparison baseline is unavailable'):
                        selector.select(self.root)
        event.unlink()
        with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'push','GITHUB_EVENT_PATH':str(event)}):
            with self.assertRaisesRegex(selector.SelectionError,'CI comparison baseline is unavailable'):
                selector.select(self.root)
    def test_invalid_ci_before_commit_still_refuses_without_head_fallback(self):
        event=self.root/'.event.json'
        for before in ('0'*40,'f'*40):
            with self.subTest(before=before):
                event.write_bytes(json.dumps({'before':before}).encode('utf-8'))
                with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'push','GITHUB_EVENT_PATH':str(event)}):
                    with self.assertRaises(selector.SelectionError):selector.select(self.root)
    def test_dispatch_missing_baseline_refuses(self):
        with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_EVENT_PATH':str(self.root/'missing')}):
            with self.assertRaises(selector.SelectionError):selector.select(self.root)
    def test_intentional_audit_needs_no_remote_comparison_baseline(self):
        self.assertEqual(('agent_tools.tests.test_leaf',),selector.select(self.root,audit=True).modules)
    def test_intentional_audit(self):
        self.assertEqual(('agent_tools.tests.test_leaf',),selector.select(self.root,self.base,audit=True).modules)
    def test_pr_uses_merge_base_with_advanced_base_branch(self):
        self.git('checkout','-qb','feature');self.write('agent_tools/leaf.py','value=4');self.git('add','.');self.git('commit','-qm','feature')
        self.git('checkout','-qb','base',self.base);self.write('base-only.kt','base');self.git('add','.');self.git('commit','-qm','base')
        base_head=self.git('rev-parse','HEAD').strip();self.git('checkout','-q','feature')
        event=self.root/'.event.json';event.write_text(json.dumps({'pull_request':{'base':{'sha':base_head}}}))
        with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'pull_request','GITHUB_EVENT_PATH':str(event)}):
            plan=selector.select(self.root)
            self.assertEqual(self.base,plan.baseline);self.assertNotIn('base-only.kt',plan.changed)
            self.assertEqual(('agent_tools.tests.test_leaf',),plan.modules)
    def test_new_branch_zero_baseline_refuses(self):
        with self.assertRaisesRegex(selector.SelectionError,'baseline is missing'):
            selector.select(self.root,'0'*40)
    def test_new_ci_gate_branch_compares_with_the_dev_it_fast_forwards(self):
        # RELEASE-001: the first push of ci/<sha12> creates the branch, so its event "before" is all zeros.
        self.write('Feature.kt','dev');self.git('add','.');self.git('commit','-qm','dev tip');dev=self.git('rev-parse','HEAD').strip()
        self.git('update-ref','refs/remotes/origin/dev',dev)
        self.write('agent_tools/leaf.py','value=5');self.git('add','.');self.git('commit','-qm','candidate')
        event=self.root/'.event.json'
        def plan(ref):
            event.write_text(json.dumps({'before':'0'*40,'created':True,'ref':ref}))
            with mock.patch.dict(os.environ,{'GITHUB_EVENT_NAME':'push','GITHUB_EVENT_PATH':str(event)}):
                return selector.select(self.root)
        candidate=plan('refs/heads/ci/0123456789ab')
        self.assertEqual(dev,candidate.baseline);self.assertNotIn('Feature.kt',candidate.changed)
        self.assertEqual(('agent_tools.tests.test_leaf',),candidate.modules)
        # Exact re-verification of the dev SHA itself compares with the root commit: every consumer runs.
        self.git('update-ref','refs/remotes/origin/dev','HEAD')
        exact=plan('refs/heads/ci/0123456789ab')
        self.assertEqual(self.base,exact.baseline);self.assertIn('Feature.kt',exact.changed)
        # Any other new branch still has no comparison baseline.
        with self.assertRaisesRegex(selector.SelectionError,'baseline is missing'):plan('refs/heads/feature')

class WorkflowExecutionTests(unittest.TestCase):
    git = GitSelectionTests.git
    write = GitSelectionTests.write
    # Override unittest fixture inheritance: the parent's tests retain their own
    # fixture while these controls execute real workflow commands on tiny suites.
    def setUp(self):
        self.workflow_source=os.environ.get("AGENT_SELECTION_WORKFLOW_SOURCE")
        GitSelectionTests.setUp(self)
        tools=Path(__file__).resolve().parents[1]
        for name in ('affected_agent_tests.py','affected_agent_test_dependencies.json','agent_test_runner.py','agent_test_session_observer.py','agent_ci_evidence.py','agent_ci_module_seconds.json'):
            shutil.copy2(tools/name,self.root/'agent_tools'/name)
        self.write('.gitignore','.rag_index/\n__pycache__/\n')
        self.write('agent_tools/tests/test_leaf.py','import unittest\nfrom agent_tools import leaf\nclass Case(unittest.TestCase):\n def test_value(self): self.assertGreater(leaf.value,0)\n')
        self.write('agent_tools/tests/test_unrelated.py',"raise RuntimeError('unrelated suite imported')\n")
        self.git('add','.');self.git('commit','-qm','tiny CI fixture');self.base=self.git('rev-parse','HEAD').strip()
    def workflow_command(self):
        workflow=Path(self.workflow_source or Path(__file__).resolve().parents[2]/'.github/workflows/fast-checks.yml')
        lines=workflow.read_text().splitlines();start=next(i for i,line in enumerate(lines) if '- name: Test ' in line and 'agent tools' in line)
        run=next(i for i in range(start+1,len(lines)) if lines[i].lstrip().startswith('run:'))
        value=lines[run].split('run:',1)[1].strip()
        if value=='|':
            body=[]
            for line in lines[run+1:]:
                if line and not line.startswith('          '):break
                body.append(line[10:] if line else '')
            value='\n'.join(body)
        return value.replace('python ',shlex.quote(sys.executable)+' ')
    def execute_workflow(self):
        event=self.root/'.event.json';event.write_text(json.dumps({'before':self.base}))
        env={**os.environ,'GITHUB_EVENT_NAME':'push','GITHUB_EVENT_PATH':str(event),'GITHUB_SHA':self.git('rev-parse','HEAD').strip(),'PATH':str(Path(sys.executable).parent)+':'+os.defpath,'AUDIT_AGENT_TESTS':''}
        return subprocess.run(['bash','-c',self.workflow_command()],cwd=self.root,env=env,capture_output=True,text=True)
    def test_actual_ci_product_only_never_imports_agent_suites(self):
        self.write('Feature.kt','changed product');result=self.execute_workflow()
        self.assertEqual(0,result.returncode,result.stderr);self.assertIn('"selectedModuleCount": 0',result.stdout)
    def test_actual_ci_gate_runs_complete_suite_with_retained_report(self):
        # Hosted CI runs the complete agent suite when any agent input changed; this
        # first shard owns only test_leaf, so the unrelated suite runs in another shard.
        self.write('agent_tools/leaf.py','value=3');result=self.execute_workflow()
        self.assertEqual(0,result.returncode,result.stderr);self.assertIn('"selectedModuleCount": 2',result.stdout)
        self.assertIn('"assignedModules": ["agent_tools.tests.test_leaf"]',result.stdout)
        reports=list((self.root/'.rag_index/agent-test-runs').glob('*/report.json'))
        self.assertEqual(1,len(reports));report=json.loads(reports[0].read_text())
        self.assertEqual(1,report['counts']['testsRun']);self.assertTrue(report['successful'])

class CliIncludeTests(unittest.TestCase):
    git = GitSelectionTests.git
    write = GitSelectionTests.write
    setUp = WorkflowExecutionTests.setUp
    def run_include(self):
        self.write('scripts/test_windows_fixture_stage_acl.py','import unittest\nclass Case(unittest.TestCase):\n def test_product_permission_check(self): self.assertTrue(True)\n')
        self.git('add','.');self.git('commit','-qm','existing script native check');self.base=self.git('rev-parse','HEAD').strip()
        self.write('Feature.kt','product edit')
        args=[sys.executable,str(self.root/'agent_tools/affected_agent_tests.py'),'--baseline',self.base,'--run','--include',
              'agent_tools.tests.test_leaf.Case.test_value','scripts.test_windows_fixture_stage_acl.Case']
        return args
    def test_product_only_preserves_existing_script_check_and_skips_agent_ids(self):
        result=subprocess.run(self.run_include(),cwd=self.root,text=True,capture_output=True)
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertIn('Ran 1 test',result.stderr)
        self.assertIn('scripts.test_windows_fixture_stage_acl.Case.test_product_permission_check',result.stdout)
        self.assertNotIn('AGENT_TEST_TIMING {"schemaVersion": 1, "testId": "agent_tools.tests.test_leaf',result.stdout)
    def test_tool_dependency_runs_original_selected_class_method_ids(self):
        args=self.run_include();self.write('agent_tools/leaf.py','value=4')
        result=subprocess.run(args,cwd=self.root,text=True,capture_output=True)
        self.assertEqual(0,result.returncode,result.stderr);self.assertIn('Ran 2 tests',result.stderr)
        self.assertIn('agent_tools.tests.test_leaf.Case.test_value',result.stdout)
    def test_serial_cli_source_drift_cannot_claim_completed_success(self):
        args=self.run_include()
        self.write('scripts/test_windows_fixture_stage_acl.py',"import unittest\nfrom pathlib import Path\nclass Case(unittest.TestCase):\n def test_product_permission_check(self): Path('Feature.kt').write_text('changed during tests')\n")
        self.git('add','.');self.git('commit','-qm','drift fixture');args[args.index('--baseline')+1]=self.git('rev-parse','HEAD').strip()
        result=subprocess.run(args,cwd=self.root,text=True,capture_output=True)
        self.assertEqual(2,result.returncode,result.stderr);self.assertIn('Repository changed during selected tests',result.stderr)


# Immutable full M workflow, not a reconstructed old command. Raw hash is checked
# before line-ending normalization. Existing agent_ci_shards/*.yml byte policy
# preserves this payload on Windows checkouts.
_NATIVE_M_WORKFLOW_SHA256 = '784847ced09d7ada2ad9e9e721212dded766a5e710eca2a5b94d8028ccf2d054'
_NATIVE_CAUSAL_STEPS = (
    'Verify native managed-check locking and receipts',
    'Verify affected CP117 PowerShell causal guards',
)


def _native_m_workflow():
    raw = (Path(__file__).parent / 'fixtures' / 'agent_ci_shards' /
           'windows-native-causal.M.before.yml').read_bytes()
    assert len(raw) == 22483 and hashlib.sha256(raw).hexdigest() == _NATIVE_M_WORKFLOW_SHA256, 'immutable M workflow bytes changed'
    # Full file from commit bba6fd39c01f2e86bfc1e94c10a0a48c9877d20d;
    # exact-pushed-beforeimages.zip SHA a90853ead43a3b175932607cc620e145c8b82bf0edae28a5d6fa310eb2a21c36.
    return raw


def _native_causal_commands(raw, steps=_NATIVE_CAUSAL_STEPS):
    assert len(raw) <= 65536, 'native workflow source bound'
    text = raw.decode('utf-8').replace('\r\n', '\n')
    assert '\r' not in text, 'lone CR in native workflow'
    lines = text.splitlines()
    commands = {}
    for name in steps:
        starts = [i for i, line in enumerate(lines) if line == '      - name: ' + name]
        assert len(starts) == 1, 'native causal step must be unique'
        start = starts[0]
        end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith('      - ')), len(lines))
        block = lines[start:end]
        # TEST-006 continuation runs the step after an earlier failed check;
        # every other condition or ignored failure is still refused.
        if block[1:2] == ['        if: ${{ !cancelled() }}']:
            block = block[:1] + block[2:]
        assert not any(line.startswith(('        if:', '        continue-on-error:')) for line in block), 'native causal step must fail normally and remain unconditional'
        runs = [i for i, line in enumerate(block) if line.startswith('        run:')]
        assert len(runs) == 1, 'native causal run must be unique'
        index = runs[0]
        value = block[index].split('run:', 1)[1].strip()
        if value == '>-':
            body = block[index + 1:]
            assert body and all(not line or line.startswith('          ') for line in body), 'folded native command fields changed'
            value = ' '.join(line.strip() for line in body if line.strip())
        args = shlex.split(value, comments=False)
        assert args[:2] == ['python', 'agent_tools/affected_agent_tests.py'], 'actual selector command required'
        assert args.count('--include') == 1 and '--run' in args, 'explicit native causal include run required'
        include = args.index('--include')
        assert include + 1 < len(args) and all(not item.startswith('-') for item in args[include + 1:]), 'native selector list must be literal and nonempty'
        commands[name] = args
    return commands


class WindowsNativeCausalEnrollmentTests(unittest.TestCase):
    """Real CLI enrollment component; inert controls never claim native success."""
    git = GitSelectionTests.git
    write = GitSelectionTests.write
    setUp = WorkflowExecutionTests.setUp

    def _controls(self):
        self.write('agent_tools/tests/test_unaffected.py',
                   'import unittest\nclass Case(unittest.TestCase):\n def test_value(self): self.assertTrue(True)\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'preexisting unchanged include control')
        self.base = self.git('rev-parse', 'HEAD').strip()
        self.write('agent_tools/leaf.py', 'value=4')
        event = self.root / '.event.json'
        event.write_text(json.dumps({'before': self.base}), encoding='utf-8')
        self.native_event = event
        self.native_executions = []

    def _assert_command_covers_unaffected(self, raw, name):
        if not hasattr(self, 'native_event'):
            self._controls()
        actual = _native_causal_commands(raw, (name,))[name]
        include = actual.index('--include')
        ids = ['agent_tools.tests.test_leaf.Case.test_value',
               'agent_tools.tests.test_unaffected.Case.test_value']
        # Only two explicit seams: prepared interpreter/path and inert include
        # operands. Every actual workflow policy option through --include stays.
        argv = [sys.executable, str(self.root / actual[1]), *actual[2:include + 1], *ids]
        env = {**os.environ, 'GITHUB_EVENT_NAME': 'push',
               'GITHUB_EVENT_PATH': str(self.native_event), 'GITHUB_SHA': self.base,
               'PATH': str(Path(sys.executable).parent) + os.pathsep + os.defpath}
        result = subprocess.run(argv, cwd=self.root, env=env, capture_output=True, text=True, timeout=30)
        self.native_executions.append({'step': name, 'argv': argv, 'returncode': result.returncode,
                                       'stdout': result.stdout, 'stderr': result.stderr})
        self.assertLessEqual(len(result.stdout.encode()) + len(result.stderr.encode()), 1048576, 'inert CLI evidence bound')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        timings = [json.loads(line.removeprefix('AGENT_TEST_TIMING '))
                   for line in result.stdout.splitlines() if line.startswith('AGENT_TEST_TIMING ')]
        self.assertEqual(sorted((item['testId'], item['outcome']) for item in timings),
                         sorted((name, 'success') for name in ids),
                         'unaffected explicit selector omitted by native causal workflow')
        self.assertIn('Ran 2 tests', result.stderr)
        self.assertNotIn('unrelated suite imported', result.stdout + result.stderr)

    def test_actual_windows_causal_gates_run_unaffected_include_controls(self):
        raw = (Path(__file__).resolve().parents[2] / '.github/workflows/windows-desktop.yml').read_bytes()
        for name in _NATIVE_CAUSAL_STEPS:
            with self.subTest(step=name):
                self._assert_command_covers_unaffected(raw, name)

    def test_preserved_m_same_positive_omits_only_the_unaffected_control(self):
        for name in _NATIVE_CAUSAL_STEPS:
            case = unittest.FunctionTestCase(lambda name=name: self._assert_command_covers_unaffected(_native_m_workflow(), name))
            result = unittest.TestResult()
            unittest.TestSuite([case]).run(result)
            self.assertEqual((result.testsRun, len(result.failures), len(result.errors), len(result.skipped)), (1, 1, 0, 0))
            self.assertIn('unaffected explicit selector omitted', result.failures[0][1])
            record = self.native_executions[-1]
            rows = [json.loads(line.removeprefix('AGENT_TEST_TIMING '))
                    for line in record['stdout'].splitlines() if line.startswith('AGENT_TEST_TIMING ')]
            self.assertEqual([(item['testId'], item['outcome']) for item in rows],
                             [('agent_tools.tests.test_leaf.Case.test_value', 'success')])

    def _assert_immutable_selectors(self, raw):
        before = _native_causal_commands(_native_m_workflow())
        for variant in (raw, raw.decode('utf-8').replace('\r\n', '\n').replace('\n', '\r\n').encode('utf-8')):
            current = _native_causal_commands(variant)
            for name in _NATIVE_CAUSAL_STEPS:
                expected = before[name]
                actual = current[name]
                self.assertEqual(actual[:actual.index('--include') + 1],
                                 ['python', 'agent_tools/affected_agent_tests.py', '--audit', '--baseline', 'HEAD', '--run', '--include'])
                self.assertEqual(actual[actual.index('--include') + 1:], expected[expected.index('--include') + 1:])

    def test_both_audit_head_commands_preserve_all_immutable_m_selectors(self):
        raw = (Path(__file__).resolve().parents[2] / '.github/workflows/windows-desktop.yml').read_bytes()
        self._assert_immutable_selectors(raw)
        with self.assertRaisesRegex(AssertionError, 'lone CR'):
            _native_causal_commands(raw.replace(b'\r\n', b'\n').replace(b'jobs:\n', b'jobs:\r', 1))

    def test_preserved_readiness_step_collision_is_causal_RED(self):
        folder = Path(__file__).parent / 'fixtures/windows_readiness_workflow_before'
        raw = (folder / 'windows-desktop.yml').read_bytes()
        provenance = json.loads((folder / 'provenance.json').read_bytes())
        self.assertEqual(provenance['sha256'], hashlib.sha256(raw).hexdigest())
        with self.assertRaises(AssertionError):
            self._assert_immutable_selectors(raw)
        current = (Path(__file__).resolve().parents[2] / '.github/workflows/windows-desktop.yml').read_bytes()
        self._assert_immutable_selectors(current)

    def test_readiness_native_step_runs_explicit_unaffected_controls(self):
        raw = (Path(__file__).resolve().parents[2] / '.github/workflows/windows-desktop.yml').read_bytes()
        name = 'Verify Windows readiness native causal guards'
        actual = _native_causal_commands(raw, (name,))[name]
        self.assertEqual(actual, ['python', 'agent_tools/affected_agent_tests.py', '--audit', '--baseline', 'HEAD', '--run', '--include',
            'agent_tools.tests.test_readiness_windows_guest.NativeWindowsWtsTests',
            'agent_tools.tests.test_windows_new_process_roles',
            'agent_tools.tests.test_windows_lease_receipt_race',
            'agent_tools.tests.test_readiness_windows_processes.NativeWindowsProcessTests.test_actual_complete_census_before_RED_fixed_native_identity_GREEN',
            'agent_tools.tests.test_readiness_windows_processes.NativeWindowsProcessTests.test_actual_native_process_handle_birth_and_image',
            'agent_tools.tests.test_readiness_windows_processes.NativeWindowsProcessTests.test_complete_background_before_RED_verified_role_GREEN',
            'agent_tools.tests.test_readiness_windows_processes.NativeWindowsProcessTests.test_signature_account_session_and_path_mismatches_remain_blocked',
            'agent_tools.tests.test_readiness_windows_leases.WindowsLeaseProtocolTests.test_actual_windows_native_program_compiles_without_any_execution_state_effect',
            'agent_tools.tests.test_readiness_windows_leases.WindowsLeaseProtocolTests.test_native_restore_previous_output_buffer_reproduces_ack_failure_and_null_output_restores',
            'agent_tools.tests.test_windows_detach_reflection',
            'agent_tools.tests.test_windows_jobs_directory_security',
            'agent_tools.tests.test_windows_compile_acl_creation',
            'agent_tools.tests.test_windows_public_compile_causals.StreamRetention.test_actual_windows_powershell_old_RED_fixed_GREEN',
            'agent_tools.tests.test_windows_compile_followup.NativeCompiler.test_actual_complete_before_sources_RED_fixed_GREEN_without_methods_invoked',
            'agent_tools.tests.test_windows_system_image_inquiry.Evidence.test_windows_framework_compiles_exact_before_and_inquiry_without_invoking_methods',
            'agent_tools.tests.test_windows_preexec_inventory_clr',
            'agent_tools.tests.test_windows_defender_service_roles.NativeWindowsDefenderServiceTests',
            'agent_tools.tests.test_windows_desktop_background.NativeWindowsDesktopBackgroundTests.test_complete_before_RED_fixed_desktop_roles_GREEN',
            'agent_tools.tests.test_windows_desktop_background.NativeWindowsDesktopBackgroundTests.test_target_parent_package_account_and_configured_mismatches_block',
            'agent_tools.tests.test_windows_console_session_roles',
            'agent_tools.tests.test_windows_tun_terminal_audit_hosted_qualification',
            'agent_tools.tests.test_windows_tun_grant.WindowsCensusTests',
            'agent_tools.tests.test_windows_tun_grant.WindowsCollectorObservationTests',
            'agent_tools.tests.test_windows_update_grant_collectors.WindowsReaderTests.test_the_publisher_backup_open_and_census'])
        self._assert_command_covers_unaffected(raw, name)

    def test_every_windows_test_of_the_publishers_observer_type_runs_in_windows_ci(self):
        """The publisher template's C# observer (Add-ObserverType: the census and the backup reader every update row's and
        the TUN grant's collector-observe loads) is compiled and run only by Windows-only tests, and Windows CI runs agent
        tests only through the explicit include lists of its native steps. Each test that runs that type must be named in
        the readiness native step, or no automated check ever compiles it."""
        root = Path(__file__).resolve().parents[2]
        name = 'Verify Windows readiness native causal guards'
        command = _native_causal_commands((root / '.github/workflows/windows-desktop.yml').read_bytes(), (name,))[name]
        included = command[command.index('--include') + 1:]
        found = []
        # The modules that load the template's observer type through observer_function (test_windows_update_grant_collectors).
        for stem, raw in (('test_windows_tun_grant', (root / 'agent_tools/tests/test_windows_tun_grant.py').read_text(encoding='utf-8')),
                          ('test_windows_update_grant_collectors',
                           (root / 'agent_tools/tests/test_windows_update_grant_collectors.py').read_text(encoding='utf-8'))):
            tree = ast.parse(raw)
            for node in tree.body:
                if not isinstance(node, ast.ClassDef):
                    continue
                for method in node.body:
                    if isinstance(method, ast.FunctionDef) and method.name.startswith('test_') and any(
                            isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'observer_function'
                            for call in ast.walk(method)):
                        found.append('.'.join(('agent_tools.tests', stem, node.name, method.name)))
        self.assertEqual(['agent_tools.tests.test_windows_tun_grant.WindowsCensusTests.test_a_census_with_children_also_names_what_the_image_started',
                          'agent_tools.tests.test_windows_tun_grant.WindowsCollectorObservationTests.test_a_tun_observation_reads_its_need_the_brokers_child_and_its_config_pin',
                          'agent_tools.tests.test_windows_update_grant_collectors.WindowsReaderTests.test_the_publisher_backup_open_and_census'],
                         found)
        self.assertEqual([], [test for test in found if not any(test == item or test.startswith(item + '.') for item in included)],
                         'a Windows test of the publisher observer type that no Windows CI step runs')


class DocumentationResourceSelectionTests(unittest.TestCase):
    def sources(self, path):
        return {'agent_tools/tests/test_fixture.py': 'from pathlib import Path\ndef test_body():\n return Path('+repr(path)+').read_text()\n',path:None}
    def test_actual_root_markdown_fixture_is_a_dependency(self):
        path='agent_tools/tests/fixtures/recipe.md'
        self.assertEqual(('agent_tools.tests.test_fixture',),selector.select_from_sources(self.sources(path),{path}).modules)
    def test_rst_and_readme_fixture_files_are_data(self):
        for path in ('agent_tools/tests/fixtures/recipe.rst','agent_tools/tests/fixtures/README.md'):
            with self.subTest(path=path):
                self.assertEqual(('agent_tools.tests.test_fixture',),selector.select_from_sources(self.sources(path),{path}).modules)
    def test_executable_tool_resource_with_doc_extension_is_data(self):
        path='agent_tools/templates/operation.md'
        self.assertEqual(('agent_tools.tests.test_fixture',),selector.select_from_sources(self.sources(path),{path}).modules)
    def test_public_maintainer_prose_and_version_only_metadata_are_exempt(self):
        for path in ('docs/setup.md','agent_docs/development.md','AGENTS.md','README.md','agent_tools/README.md','gradle.properties'):
            with self.subTest(path=path):
                self.assertEqual((),selector.select_from_sources(self.sources(path),{path}).modules)

class GitDocumentationResourceSelectionTests(unittest.TestCase):
    git = GitSelectionTests.git
    write = GitSelectionTests.write
    setUp = GitSelectionTests.setUp
    def test_real_git_md_and_rst_fixture_change_survives_early_doc_shortcircuit(self):
        for suffix in ('md','rst'):
            path='agent_tools/tests/fixtures/recipe.'+suffix
            self.write(path,'old data')
            self.write('agent_tools/tests/test_fixture.py','from pathlib import Path\ndef test_body():\n return Path('+repr(path)+').read_text()\n')
            self.git('add','.');self.git('commit','-qm','fixture baseline');baseline=self.git('rev-parse','HEAD').strip()
            self.write(path,'changed data')
            self.assertEqual(('agent_tools.tests.test_fixture',),selector.select(self.root,baseline).modules)

class IndependentReviewPolicyControls(unittest.TestCase):
    def test_product_reader_still_omits_agent_tests(self):
        sources={'Feature.kt':None,'agent_tools/tests/test_feature_reader.py':"from pathlib import Path\nVALUE=Path('Feature.kt').read_text()"}
        self.assertEqual((),selector.select_from_sources(sources,{'Feature.kt'}).modules)
    def test_shared_mcp_selects_only_actual_consumers(self):
        sources={'agent_tools/mcp_server.py':'value=1','agent_tools/other.py':'value=2','agent_tools/tests/test_mcp.py':'from agent_tools import mcp_server','agent_tools/tests/test_other.py':'from agent_tools import other'}
        # The synthetic server has its own finite declaration.
        declaration={'scopes':[]}
        with mock.patch.dict(selector.REVIEWED_DYNAMIC_DEPENDENCIES,{'agent_tools/mcp_server.py':declaration}):
            self.assertEqual(('agent_tools.tests.test_mcp',),selector.select_from_sources(sources,{'agent_tools/mcp_server.py'}).modules)
    def test_shared_retention_selects_only_actual_consumers(self):
        sources={'agent_tools/check_output_retention.py':'value=1','agent_tools/other.py':'value=2','agent_tools/tests/test_retention.py':'from agent_tools import check_output_retention','agent_tools/tests/test_other.py':'from agent_tools import other'}
        self.assertEqual(('agent_tools.tests.test_retention',),selector.select_from_sources(sources,{'agent_tools/check_output_retention.py'}).modules)
    def test_windows_pr_filter_admits_dependency_registry_change(self):
        workflow=Path(os.environ.get('WINDOWS_AGENT_FILTER_SOURCE',Path(__file__).resolve().parents[2]/'.github/workflows/windows-desktop.yml'))
        body=workflow.read_text().split('  pull_request:',1)[1].split('jobs:',1)[0]
        import fnmatch
        filters=[line.strip()[3:-1] for line in body.splitlines() if line.strip().startswith('- "')]
        self.assertTrue(any(fnmatch.fnmatchcase('agent_tools/affected_agent_test_dependencies.json',pattern) for pattern in filters))

class DirectoryInputPolicyTests(unittest.TestCase):
    def plan(self,body):
        return selector.select_from_sources({'agent_tools/tests/fixtures/value.json':None,'agent_tools/tests/test_reader.py':body,'agent_tools/tests/test_other.py':'pass','agent_tools/tests/test_actual.py':"from pathlib import Path\nPath('agent_tools/tests/fixtures/value.json').read_text()"},{'agent_tools/tests/fixtures/value.json'})
    def test_literal_data_directory_consumes_children(self):
        for expression in ("Path('agent_tools/tests/fixtures').glob('*.json')","Path('agent_tools/tests/fixtures').rglob('*.json')","Path('agent_tools/tests/fixtures').iterdir()","os.listdir('agent_tools/tests/fixtures')","os.walk('agent_tools/tests/fixtures')"):
            with self.subTest(expression=expression):self.assertEqual(('agent_tools.tests.test_actual','agent_tools.tests.test_reader'),self.plan('from pathlib import Path\nimport os\n'+expression).modules)
    def test_copytree_source_is_consumed(self):
        self.assertEqual(('agent_tools.tests.test_actual','agent_tools.tests.test_reader'),self.plan("import shutil\nshutil.copytree('agent_tools/tests/fixtures','inert-temporary-destination')").modules)
    def test_bounded_directory_source_loader_preserves_children(self):
        self.assertEqual(('agent_tools.tests.test_actual','agent_tools.tests.test_reader'),self.plan("import importlib.util\nimportlib.util.spec_from_file_location('fixture','agent_tools/tests/fixtures')").modules)
    def test_package_directory_literal_is_not_a_resource(self):
        sources={'agent_tools/__init__.py':'','agent_tools/tests/__init__.py':'','agent_tools/leaf.py':'value=1','agent_tools/tests/test_leaf.py':'from agent_tools import leaf',
                 'agent_tools/tests/test_root.py':"from pathlib import Path\nTESTS=Path('agent_tools/tests')"}
        self.assertEqual(('agent_tools.tests.test_leaf',),selector.select_from_sources(sources,{'agent_tools/leaf.py'}).modules)
    def test_ast_walk_command_text_is_not_filesystem_source_read(self):
        sources={'agent_tools/leaf.py':'value=1','agent_tools/tests/test_leaf.py':'from agent_tools import leaf','agent_tools/tests/test_ast.py':"import ast\nTEMPLATE=\"from pathlib import Path;ROOT=Path('agent_tools')\"\nfor node in ast.walk(ast.parse(TEMPLATE)):pass"}
        self.assertEqual(('agent_tools.tests.test_leaf',),selector.select_from_sources(sources,{'agent_tools/leaf.py'}).modules)
    def test_generic_word_is_not_a_fixture_directory(self):
        sources={'agent_tools/tests/fixtures/app/output.jar':None,'agent_tools/tests/test_fixture.py':"from pathlib import Path\nPath('agent_tools/tests/fixtures/app/output.jar').read_bytes()",'agent_tools/tests/test_runtime.py':"def jars(image):\n return (image/'app').glob('*.jar')"}
        self.assertEqual(('agent_tools.tests.test_fixture',),selector.select_from_sources(sources,{'agent_tools/tests/fixtures/app/output.jar'}).modules)
    def test_imported_source_filename_read_does_not_consume_other_modules(self):
        sources={'agent_tools/value.py':'value=1','agent_tools/other.py':'value=2','agent_tools/tests/test_named.py':"from agent_tools import value as production\nfrom pathlib import Path\n(ROOT/'agent_tools'/Path(production.__file__).name).read_bytes()\nROOT=Path(__file__).parents[2]",'agent_tools/tests/test_other.py':'from agent_tools import other'}
        self.assertEqual(('agent_tools.tests.test_other',),selector.select_from_sources(sources,{'agent_tools/other.py'}).modules)
        self.assertEqual(('agent_tools.tests.test_named',),selector.select_from_sources(sources,{'agent_tools/value.py'}).modules)
    def test_pathlib_qualified_source_loader_is_statically_bounded(self):
        source="import pathlib,importlib.util\nROOT=pathlib.Path(__file__).parent\nimportlib.util.spec_from_file_location('fixture',ROOT/'fixtures/value.json')"
        self.assertEqual(('agent_tools.tests.test_actual','agent_tools.tests.test_reader'),self.plan(source).modules)
    def test_production_source_registry_is_not_a_test_dependency(self):
        # A production module that names other sources (a shipped closure) does not
        # make every importer's suite a consumer of them; footprints record reads.
        sources={'agent_tools/leaf.py':'value=1','agent_tools/shipper.py':"SHIPPED=('leaf.py','agent_tools/leaf.py')",
                 'agent_tools/tests/test_leaf.py':'from agent_tools import leaf','agent_tools/tests/test_shipper.py':'from agent_tools import shipper'}
        self.assertEqual(('agent_tools.tests.test_leaf',),selector.select_from_sources(sources,{'agent_tools/leaf.py'}).modules)


class StartupSourceIntegrityTests(unittest.TestCase):
    def isolated_root(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);root=Path(temporary.name).resolve()
        source=Path(os.environ.get('AGENT_SELECTOR_BOOT_SOURCE',Path(__file__).resolve().parents[1]))
        shutil.copytree(source,root/'agent_tools',ignore=shutil.ignore_patterns('tests','__pycache__'))
        return root
    def run_control(self,kind):
        root=self.isolated_root()
        code=r"""
import builtins, hashlib, importlib.machinery, json
from pathlib import Path
from unittest import mock
root=Path.cwd(); target=root/'agent_tools/affected_agent_test_dependencies.json'; changed=[]; reads=[]
text_reader=Path.read_text; byte_reader=Path.read_bytes; code_loader=importlib.machinery.SourceFileLoader.get_code; compiler=builtins.compile

def mutate(raw):
    value=json.loads(raw);value['loaders']['agent_tools/agent_test_runner.py']['reason']='OWNED_METADATA_CHANGED_AFTER_READ'
    target.write_text(json.dumps(value))

def text_read(path,*args,**kwargs):
    raw=text_reader(path,*args,**kwargs)
    if path.resolve()==target.resolve() and not changed:
        changed.append(True);mutate(raw)
    return raw

def byte_read(path,*args,**kwargs):
    raw=byte_reader(path,*args,**kwargs)
    if path.resolve()==target.resolve():
        reads.append(True)
        # New pipeline captures original bytes before import. Replace after the
        # actual parser read; the old pipeline uses its actual text-read seam.
        if len(reads)==2 and not changed:
            changed.append(True);mutate(raw)
    return raw

def load(loader,name):
    result=code_loader(loader,name)
    if name=='agent_tools.affected_agent_tests' and not changed:
        changed.append(True);path=root/'agent_tools/affected_agent_tests.py'
        path.write_text(text_reader(path)+'\nBOOT_RACE_PROBE=True\n')
    return result

def compile_source(raw,filename,*args,**kwargs):
    result=compiler(raw,filename,*args,**kwargs)
    if str(filename)==str(root/'agent_tools/affected_agent_tests.py') and KIND=='selector' and not changed:
        changed.append(True);path=root/'agent_tools/affected_agent_tests.py'
        path.write_text(text_reader(path)+'\nBOOT_RACE_PROBE=True\n')
    return result

KIND=__KIND__
with mock.patch.object(builtins,'compile',compile_source), mock.patch.object(Path,'read_text' ,text_read if KIND=='metadata' else text_reader), mock.patch.object(Path,'read_bytes',byte_read if KIND=='metadata' else byte_reader), mock.patch.object(importlib.machinery.SourceFileLoader,'get_code',load if KIND=='selector' else code_loader):
    from agent_tools import mcp_server as server
assert changed, 'actual startup seam did not trigger'
if KIND=='metadata':
    assert server.affected_agent_tests.REVIEWED_DYNAMIC_DEPENDENCIES['agent_tools/agent_test_runner.py']['reason'] != json.loads(text_reader(target))['loaders']['agent_tools/agent_test_runner.py']['reason']
else:
    assert not hasattr(server.affected_agent_tests,'BOOT_RACE_PROBE'), 'loaded code was not the preserved original'
error=server._check_runner_source_error()
assert error is not None, 'stale loaded bytes were admitted under new disk bytes'
with mock.patch.object(server.managed_check_lease,'acquire',side_effect=AssertionError('lease must not be acquired')):
    result=server.run_checks(area='agent_tools',level='prepush')
assert not result['ok']
assert not (root/'.rag_index/prepush_receipt.json').exists()
""".replace('__KIND__',repr(kind))
        result=subprocess.run([sys.executable,'-c',code],cwd=root,capture_output=True,text=True)
        self.assertEqual(0,result.returncode,result.stderr)
    def test_actual_timestamp_valid_old_bytecode_cannot_qualify_new_source(self):
        root=self.isolated_root()
        code=r"""
from pathlib import Path
import hashlib,os,py_compile
path=Path('agent_tools/affected_agent_tests.py');raw=path.read_bytes();info=path.stat()
py_compile.compile(str(path),doraise=True)
changed=raw.replace(b'PROSE_FILES = {"README.md"',b'PROSE_FILES = {"README.zz"',1)
assert changed!=raw and len(changed)==len(raw)
path.write_bytes(changed);os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
from agent_tools import mcp_server as server
assert 'README.zz' in server.affected_agent_tests.PROSE_FILES, 'timestamp-valid old bytecode executed'
assert 'README.md' not in server.affected_agent_tests.PROSE_FILES
assert server._check_runner_source_error() is None
assert hashlib.sha256(changed).hexdigest()==server.affected_agent_tests.LOADED_SELECTOR_SOURCE_SHA256
"""
        result=subprocess.run([sys.executable,'-c',code],cwd=root,capture_output=True,text=True)
        self.assertEqual(0,result.returncode,result.stderr)
    def test_cli_loaded_sources_changed_are_refused_before_snapshot(self):
        for name in ('affected_agent_tests.py','affected_agent_test_dependencies.json'):
            with self.subTest(name=name):
                root=self.isolated_root()
                code=r"""
from pathlib import Path
from unittest import mock
from agent_tools import affected_agent_tests as selector
path=Path('agent_tools')/__NAME__
path.write_bytes(path.read_bytes()+b'\n')
with mock.patch.object(selector,'snapshot',side_effect=AssertionError('snapshot must not run')):
    assert selector.main(['--run'])==2
""".replace('__NAME__',repr(name))
                result=subprocess.run([sys.executable,'-c',code],cwd=root,capture_output=True,text=True)
                self.assertEqual(0,result.returncode,result.stderr)
    def test_managed_duration_source_drift_refuses_before_planning(self):
        for name in ('agent_ci_evidence.py', 'agent_ci_module_seconds.json'):
            with self.subTest(name=name):
                root = self.isolated_root()
                code = r"""
from pathlib import Path
from unittest import mock
from agent_tools import mcp_server as server
path = Path('agent_tools') / __NAME__
path.write_bytes(path.read_bytes() + b'\n')
with mock.patch.object(server, '_commands_for', side_effect=AssertionError('stale planning')):
    answer = server.run_checks(area='agent_tools', level='prepush', dry_run=True)
assert answer['blockers'] == [{'phase': 'check-source', 'state': 'changed-after-load'}], answer
""".replace('__NAME__', repr(name))
                result = subprocess.run([sys.executable, '-B', '-c', code], cwd=root,
                                        capture_output=True, text=True)
                self.assertEqual(0, result.returncode, result.stderr)

    def test_metadata_changed_after_actual_parse_read_is_refused_before_lease(self):
        self.run_control('metadata')
    def test_selector_changed_after_actual_compile_is_refused_before_lease(self):
        self.run_control('selector')

class ActualPlannerPolicyTests(unittest.TestCase):
    def actual(self,selection):
        source=Path(__file__).resolve().parents[1]/'mcp_server.py';tree=ast.parse(source.read_bytes());chosen=[]
        for n in tree.body:
            if isinstance(n,ast.FunctionDef) and n.name in {'_commands_for', '_managed_agent_groups'}:chosen.append(n)
            elif isinstance(n,(ast.Assign,ast.AnnAssign)) and any(isinstance(t,ast.Name) and t.id in {'FOCUSED_COMMANDS','PREPUSH_COMMANDS'} for t in (n.targets if isinstance(n,ast.Assign) else [n.target])):chosen.append(n)
        ns={'sys':sys,'AGENT_TEST_PYTHON':sys.executable,'REPO_ROOT':source.parents[1],'affected_agent_tests':selector,'_agent_test_selection':lambda:selection}
        ns.update(agent_ci_evidence=agent_ci_evidence, _AGENT_TEST_DURATION_PATH=agent_ci_evidence.DURATIONS,
                  _SELECTOR_IMPORT_BYTES={agent_ci_evidence.DURATIONS: agent_ci_evidence.DURATIONS.read_bytes()})
        futures = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == "__future__"]
        module = ast.Module(body=[*futures, *chosen], type_ignores=[])
        exec(compile(module, str(source), "exec", dont_inherit=True), ns)
        return ns

    def test_extracted_planner_preserves_postponed_annotations(self):
        ns = self.actual(selector.Selection("a", (), (), 0))
        self.assertNotIn("Sequence", ns)
        self.assertEqual("Sequence[str]", ns["_managed_agent_groups"].__annotations__["modules"])

    def test_actual_product_prepush_omits_agent_commands(self):
        ns=self.actual(selector.Selection('a',('Feature.kt',),(),2))
        self.assertFalse(any('unittest' in c for c in ns['_commands_for']('desktop','prepush')))
    def test_actual_focused_runs_selected_modules(self):
        names = ['agent_tools.tests.test_policy_fixture_' + name for name in ('a', 'b', 't', 'x', 'z')]
        gate = 'agent_tools.tests.test_ssh_connection_session_close'
        unit = [sys.executable, '-m', 'unittest']
        selection = selector.Selection('a', ('agent_tools/leaf.py',), (gate, *reversed(names)), 9)
        ns = self.actual(selection)
        self.assertEqual([unit + [gate], *(unit + [name] for name in names), ['./scripts/check_docs_hygiene.sh']],
                         ns['_commands_for']('agent_tools', 'focused'))

if __name__=='__main__':unittest.main()
