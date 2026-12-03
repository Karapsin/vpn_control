"""Actual PowerShell 5.1 controller semantics over an inert fixed OS boundary.

These tests never create a Windows job/process/token, contact a fixture, or read
secure-desktop input. The real bootstrap controller, real parser and C# types run
on Windows CI; token/ACL/kernel/VM acceptance remains a separate native gate.
"""
import ast,hashlib,json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
from agent_tools import windows_uac_visual_bounds as bounds
from agent_tools import windows_uac_visual as visual

FIXTURE=Path(__file__).parent/'fixtures/windows_uac_visual_bounds'

@unittest.skipUnless(os.name=='nt'and shutil.which('powershell.exe'),'requires actual Windows PowerShell 5.1; no PowerShell/C# compiler here')
class PowerShellBootstrapTests(unittest.TestCase):
    def run_fixture(self,name,payload):
        with tempfile.TemporaryDirectory(prefix='uac-bounds-inert-')as directory:
            root=Path(directory);path=root/name;path.write_bytes((FIXTURE/name).read_bytes())
            (root/'input.json').write_text(json.dumps(payload),encoding='ascii')
            result=subprocess.run(['powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(path)],capture_output=True,text=True,timeout=60)
        self.assertEqual(0,result.returncode,result.stderr[-12000:]);return json.loads(result.stdout)

    def run_compiler_fixture(self, bootstrap, **inputs):
        return self.run_fixture('bootstrap_semantics.ps1', {
            'bootstrap': bootstrap,
            'parent': bounds.PARENT.replace('__BOOTSTRAP__', bounds.BOOTSTRAP),
            'inert': (FIXTURE / 'inert_compiler.cs').read_text(encoding='ascii'),
            **inputs,
        })

    def test_real_bootstrap_requires_creation_job_attribute_deadline_and_complete_cleanup(self):
        bootstrap=bounds.BOOTSTRAP
        if os.environ.get('VPN_UAC_BOUNDS_V1_BOOTSTRAP')=='1':bootstrap=(FIXTURE/'v1/windows_uac_visual_bounds_bootstrap.ps1.before.source').read_text(encoding='ascii')
        rows=self.run_compiler_fixture(bootstrap)
        self.assertEqual(12,len(rows));self.assertTrue(rows[0]['accepted'],rows[0]);self.assertTrue(rows[0]['realDeclarationMetadataObserved'])
        self.assertIn('job,limits,attributes-init,job-attribute,create,image-query,job-bound,resume,',rows[0]['calls'])
        self.assertLess(rows[0]['calls'].index('attributes-delete,'),rows[0]['calls'].index('close-101,'))
        self.assertIn('UpdateProcThreadAttribute,',rows[0]['declarations']);self.assertNotIn('AssignProcessToJobObject,',rows[0]['declarations'])
        for row in rows[1:]:
            with self.subTest(case=row['case']):self.assertFalse(row['accepted'],row)
        for row in rows:
            with self.subTest(case=row['case']):
                if row['case']in ('attribute-init','attribute-update'):self.assertNotIn('create,',row['calls'])
                if row['case']in ('created-late','bound-late','create-unknown','job-binding'):self.assertNotIn('resume,',row['calls'])
                if row['case']=='exited-expired':self.assertNotIn('code,',row['calls'])
                self.assertFalse(row['attributesAlive'],row)
        self.assertIn('terminate-job,',next(r for r in rows if r['case']=='create-unknown')['calls'])
        for row in rows:
            if row['case']in ('created-late','bound-late','exited-expired','cleanup-expired'):self.assertIn('compiler_deadline',row['reason'])

    def test_compiler_identifies_suspended_process_from_retained_handle(self):
        replay = FIXTURE / 'compiler-image-076be'
        evidence = json.loads((replay / 'provenance.json').read_bytes())
        self.assertEqual(evidence['nativeIdentity']['observedImage'], 'missing')
        bootstrap = bounds.BOOTSTRAP
        if os.environ.get('VPN_UAC_COMPILER_IMAGE_BEFORE') == '1':
            raw = (replay / 'windows_uac_visual_bounds_bootstrap.ps1.before.source').read_bytes()
            digest = '35a7ad6dc12f9a7f8c1ddd34bf7f138871d02e58f506f106af6498388b9acd71'
            self.assertEqual(evidence['beforeSha256'], digest)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            bootstrap = raw.decode('ascii')
        cases = (
            'native-missing-cim-image', 'empty-cim-image', 'wrong-handle-image',
            'image-query-failed', 'empty-handle-image', 'image-length-overflow',
            'image-length-mismatch', 'wrong-parent', 'wrong-session', 'owner-query-failed',
            'wrong-owner-sid',
        )
        rows = self.run_compiler_fixture(bootstrap, cases=cases, nativeIdentity=evidence['nativeIdentity'])
        self.assertEqual([row['case'] for row in rows], list(cases))
        observed = rows[0]
        if not observed['accepted']:
            self.assertEqual(observed['reason'], 'compiler_identity', observed)
            self.assertNotIn('job-bound,', observed['calls'])
            self.assertNotIn('resume,', observed['calls'])
            self.assertIn('terminate-process,', observed['calls'])
            self.assertTrue(observed['jobClosed'], observed)
            self.fail('native_missing_cim_image_refused: ' + str(observed))
        for row in rows[:2]:
            with self.subTest(case=row['case']):
                self.assertTrue(row['accepted'], row)
                self.assertTrue(row['imageDeclarationObserved'], row)
                self.assertEqual(row['calls'].count('image-query,'), 1)
                self.assertIn('create,image-query,job-bound,resume,', row['calls'])
        for row in rows[2:]:
            with self.subTest(case=row['case']):
                self.assertFalse(row['accepted'], row)
                self.assertEqual(row['reason'], 'compiler_identity', row)
                self.assertNotIn('job-bound,', row['calls'])
                self.assertNotIn('resume,', row['calls'])
                self.assertIn('terminate-process,', row['calls'])
                self.assertIn('terminate-job,', row['calls'])
                self.assertTrue(row['jobClosed'], row)
        for row in rows[2:7]:
            self.assertIn('create,image-query,', row['calls'])
        for row in rows[7:]:
            self.assertNotIn('image-query,', row['calls'])

    def test_same_suspended_compiler_identity_oracle_is_red_on_exact_s4(self):
        self.red(
            'test_compiler_identifies_suspended_process_from_retained_handle',
            'VPN_UAC_COMPILER_IMAGE_BEFORE',
            'native_missing_cim_image_refused',
        )

    def test_real_parent_and_child_vm_identity_admission_uses_uuid_with_short_computer_name(self):
        parent=bounds.PARENT.replace('__BOOTSTRAP__',bounds.BOOTSTRAP);child=bounds.CHILD.replace('__NATIVE_WINDOW__',visual._NATIVE_WINDOW)
        if os.environ.get('VPN_UAC_BOUNDS_V1_IDENTITY')=='1':
            tree=ast.parse((FIXTURE/'v1/windows_uac_visual_bounds.py.before.source').read_bytes())
            values={node.targets[0].id:ast.literal_eval(node.value)for node in tree.body if isinstance(node,ast.Assign)and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)and node.targets[0].id in ('PARENT','CHILD')}
            parent=values['PARENT'];child=values['CHILD'].replace('__NATIVE_WINDOW__',visual._NATIVE_WINDOW)
        rows=self.run_fixture('deployment_semantics.ps1',{'parent':parent,'child':child})
        self.assertEqual(4,len(rows));self.assertEqual([True,False,True,False],[r['accepted']for r in rows],rows);self.assertTrue(all(r['computerName']=='UAC-FIXTURE'for r in rows))

    def test_same_real_bootstrap_creation_oracle_is_red_on_exact_v1(self):
        self.red('test_real_bootstrap_requires_creation_job_attribute_deadline_and_complete_cleanup','VPN_UAC_BOUNDS_V1_BOOTSTRAP','unsafe_unowned_create')

    def test_same_real_identity_oracle_is_red_on_exact_v1(self):
        self.red('test_real_parent_and_child_vm_identity_admission_uses_uuid_with_short_computer_name','VPN_UAC_BOUNDS_V1_IDENTITY','v1_computer_name_predicate_refused')

    def red(self,method,variable,discriminator):
        result=subprocess.run([sys.executable,'-m','unittest',__name__+'.PowerShellBootstrapTests.'+method],env={**os.environ,variable:'1'},capture_output=True,text=True,timeout=90)
        self.assertNotEqual(0,result.returncode);self.assertIn(discriminator,result.stderr);self.assertIn('Ran 1 test',result.stderr)
        for unrelated in ('production function absent','native identity admission absent','ParserError','CompileAssemblyFromSource'):
            self.assertNotIn(unrelated,result.stderr)

if __name__=='__main__':unittest.main()
