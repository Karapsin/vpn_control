"""Actual direct API and SourceSession pre-dispatch refusal; no host/guest/native effects."""
import base64,hashlib,importlib,json,os,shutil,subprocess,sys,tempfile,types,unittest,uuid
from pathlib import Path
from unittest import mock
from agent_tools.source_module_loader import SourceSession,Adapter
from agent_tools.tests.test_windows_uac_visual import binding,MACHINE,OPERATION


@unittest.skipUnless(os.name=='posix','POSIX native dispatcher source lifetime')
class ResourceCustodyTests(unittest.TestCase):
    def scenario(self,route,mutation,resource='windows_uac_visual_bounds.cs',*,late=False,status=False):
        before=os.environ.get('VPN_UAC_BOUNDS_V1_CUSTODY')=='1'
        source=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='uac-bounds-custody-')as temporary:
            root=Path(temporary).resolve();directory=root/'agent_tools'
            shutil.copytree(source,directory,ignore=shutil.ignore_patterns('tests','__pycache__'))
            shutil.copytree(source.parent/'scripts',root/'scripts',ignore=shutil.ignore_patterns('__pycache__'))
            if before:
                fixture=Path(__file__).parent/'fixtures/windows_uac_visual_bounds/v1'
                for item in fixture.iterdir():
                    if item.name.endswith('.before.source'):(directory/item.name.removesuffix('.before.source')).write_bytes(item.read_bytes())
            path=directory/resource;original=path.read_bytes()
            if mutation=='restore':path.write_bytes(original+b'\n// inert cache marker\n')
            session=None;prefix=None
            try:
                if route=='session':
                    session=SourceSession(directory,'windows_uac_visual');module=session.module
                    endpoint=Adapter(directory,'windows_uac_visual',session=session)
                else:
                    prefix='_uac_direct_'+uuid.uuid4().hex;package=types.ModuleType(prefix);package.__path__=[str(directory)];sys.modules[prefix]=package
                    module=importlib.import_module(prefix+'.windows_uac_visual');endpoint=module
                leaf=module.bounds
                def change():
                    if mutation=='restore':path.write_bytes(original)
                    elif mutation=='replace':
                        replacement=path.with_name(path.name+'.new');replacement.write_bytes(original);os.replace(replacement,path)
                    elif mutation=='physical':path.write_bytes(b'malformed resource\n')
                    elif mutation=='cached':setattr(leaf,'LAUNCHER'if resource.endswith('.cs')else 'BOOTSTRAP',getattr(leaf,'LAUNCHER'if resource.endswith('.cs')else 'BOOTSTRAP')+'\n// cached mutation\n')
                    elif mutation=='code':leaf._EXECUTING_CODE=compile('pass',str(path),'exec')
                calls=[]
                def send(*args,**kwargs):
                    calls.append(args)
                    if late:change()
                    raise OSError('inert transport unknown')
                inputs={'deploymentId':MACHINE,'operationId':OPERATION,'step':'raise'}
                with (mock.patch.object(module,'_binding',return_value=binding()),
                      mock.patch.object(module,'_published_visual_source',return_value='a'*40,create=True),
                      mock.patch.object(module.uac,'_send',side_effect=send)):
                    if status:
                        result=endpoint.prompt(root,inputs)
                        self.assertEqual(1,len(calls));self.assertIn(result['state'],('refused','unknown'))
                        # Preserve the original consumed intent, then corrupt a resource before its status call.
                        change()
                    elif not late:change()
                    refused=False
                    try:endpoint.prompt(root,inputs)
                    except (ValueError,OSError,UnicodeError):refused=True
                    self.assertTrue(refused,'stale resources were not refused before/result admission')
                    self.assertEqual(1 if late or status else 0,len(calls),'unguarded dispatch reached the transport')
                    self.assertFalse((root/'.runtime/windows-uac-visual'/OPERATION/'raise.result.json').exists())
            finally:
                if session is not None:session.close()
                if prefix:
                    for name in list(sys.modules):
                        if name==prefix or name.startswith(prefix+'.'):sys.modules.pop(name,None)

    def test_altered_at_import_restored_before_actual_direct_and_session_dispatch_refuses(self):
        for route in ('direct','session'):
            for resource in ('windows_uac_visual_bounds.cs','windows_uac_visual_bounds_bootstrap.ps1'):
                with self.subTest(route=route,resource=resource):self.scenario(route,'restore',resource)

    def test_stale_cached_malformed_and_same_bytes_replacement_refuse_before_contact(self):
        for route in ('direct','session'):
            for resource in ('windows_uac_visual_bounds.cs','windows_uac_visual_bounds_bootstrap.ps1'):
                for mutation in ('replace','cached','physical'):
                    with self.subTest(route=route,resource=resource,mutation=mutation):self.scenario(route,mutation,resource)

    def test_leaf_code_owner_and_same_bytes_module_replacement_refuse_before_contact(self):
        for route in ('direct','session'):
            for mutation in ('replace','code'):
                with self.subTest(route=route,mutation=mutation):self.scenario(route,mutation,'windows_uac_visual_bounds.py')

    def test_resources_remain_held_through_dispatch_and_original_status(self):
        for route in ('direct','session'):
            with self.subTest(route=route,phase='during'):self.scenario(route,'replace',late=True)
            with self.subTest(route=route,phase='status'):self.scenario(route,'replace',status=True)


@unittest.skipUnless(os.name=='posix','POSIX causal beforeimage source fixture')
class ResourceCustodyCausalProof(unittest.TestCase):
    def test_same_actual_public_boundary_fails_on_preserved_v1(self):
        command=[sys.executable,'-m','unittest',__name__+'.ResourceCustodyTests.test_altered_at_import_restored_before_actual_direct_and_session_dispatch_refuses']
        result=subprocess.run(command,env={**os.environ,'VPN_UAC_BOUNDS_V1_CUSTODY':'1'},capture_output=True,text=True,timeout=60)
        self.assertNotEqual(0,result.returncode);self.assertIn('stale resources were not refused',result.stderr);self.assertIn('Ran 1 test',result.stderr)

if __name__=='__main__':unittest.main()
