"""Saved-plan resources belong to their source request before guarded returns.

All processes/config/key files are synthetic or local-only; no native transport.
"""
import ast,hashlib,importlib.util,json,os,re,shutil,subprocess,sys,tempfile,time,types,unittest,uuid
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
FIXTURES=HERE/'fixtures/source_saved_plan_lifecycle'
ORIGINAL='--original'in sys.argv
if ORIGINAL:sys.argv.remove('--original')
COORDINATOR_POSIX=os.name=='posix'and all(hasattr(os,name)for name in ('O_NOFOLLOW','O_DIRECTORY','geteuid'))
PROVENANCE_SHA='cc43da47cc2cb84db0320ebb06832e507308eb9c5d2986d572051b7c8867b7b0'
raw_provenance=(FIXTURES/'provenance.json').read_bytes()
if hashlib.sha256(raw_provenance).hexdigest()!=PROVENANCE_SHA:raise ValueError('saved_plan_fixture_provenance')
PROVENANCE=json.loads(raw_provenance)
RAW_FIXTURES={}
for role,row in PROVENANCE['files'].items():
 raw=(FIXTURES/row['file']).read_bytes()
 if len(raw)!=row['bytes']or hashlib.sha256(raw).hexdigest()!=row['sha256']:raise ValueError('saved_plan_fixture_bytes')
 RAW_FIXTURES[role]=raw

def allfds():
 out=set()
 for name in os.listdir('/dev/fd'):
  try:os.fstat(int(name));out.add(int(name))
  except OSError:pass
 return out
SOURCE_FILES=('agent_tools/check_output_retention.py', 'agent_tools/native_review_source_closure.py', 'agent_tools/private_config_custody.py', 'agent_tools/private_inventory_lock.py', 'agent_tools/readiness.py', 'agent_tools/readiness_nested_channel.py', 'agent_tools/readiness_nested_membership.py', 'agent_tools/readiness_ssh_master.py', 'agent_tools/readiness_transport.py', 'agent_tools/source_module_loader.py', 'agent_tools/ssh_automatic_program.py', 'agent_tools/ssh_channel_inventory_diagnostics.py', 'agent_tools/ssh_channel_keeper.py', 'agent_tools/ssh_channel_keeper_entry.py', 'agent_tools/ssh_channel_selection.py', 'agent_tools/ssh_connection_recovery.py', 'agent_tools/ssh_connection_session.py', 'agent_tools/ssh_direct_nested_channel.py', 'agent_tools/ssh_dispatch_admission.py', 'agent_tools/ssh_fresh_nested_channel.py', 'agent_tools/ssh_nested_socket_noninteractive_observation.py', 'agent_tools/ssh_nested_socket_owned_home_observation.py', 'agent_tools/ssh_nested_socket_retirement.py', 'agent_tools/ssh_nested_socket_route_diagnostic.py', 'agent_tools/ssh_recovery_adoption.py', 'agent_tools/ssh_transport.py')
F=types.SimpleNamespace(allfds=allfds)
class _Fixture:
 @classmethod
 def setUpClass(cls):
  cls.temp=tempfile.TemporaryDirectory(dir=Path.home());F.ROOT=Path(cls.temp.name);root=F.ROOT
  (root/'agent_tools').mkdir();(root/'scripts').mkdir()
  for relative in SOURCE_FILES:shutil.copy2(REPO/relative,root/relative)
  if ORIGINAL:
   for role,row in PROVENANCE['files'].items():(root/'agent_tools'/row['target']).write_bytes(RAW_FIXTURES[role])
  cls.name='_saved_plan_owned_'+uuid.uuid4().hex;path=root/'agent_tools/source_module_loader.py';spec=importlib.util.spec_from_file_location(cls.name,path);cls.loader=importlib.util.module_from_spec(spec);sys.modules[cls.name]=cls.loader;spec.loader.exec_module(cls.loader)
  for name in ('inner.key','gateway.key','known_hosts'):
   p=root/name;p.write_bytes(b'PUBLIC SYNTHETIC FIXTURE\n');p.chmod(0o600)
  p=root/'.runtime/synthetic-credential';p.parent.mkdir(mode=0o700);p.write_bytes(b'X');p.chmod(0o600);cls.credential=str(p)
  config={'schemaVersion':1,'hosts':{'gateway':{'host':'gateway.example.invalid','port':2222,'user':'fixture','identityFile':str(root/'gateway.key'),'knownHostsFile':str(root/'known_hosts')},'inner':{'host':'unused-inner','port':22,'user':'fixture','identityFile':'/home/fixture/.ssh/key','knownHostsFile':'/home/fixture/.ssh/known_hosts','transport':'nested','gateway':'gateway','remoteHostAlias':'inner','remoteControlPath':'/tmp/vpn-channel-0123456789abcdef0123456789abcdef/m','remoteConfigFile':'/home/fixture/.ssh/config'}}}
  p=root/'.vm-hosts.local.json';p.write_text(json.dumps(config));p.chmod(0o600)
 @classmethod
 def tearDownClass(cls):sys.modules.pop(cls.name,None);cls.temp.cleanup()
F.FullCallerBuild=_Fixture

@unittest.skipUnless(COORDINATOR_POSIX,"actual POSIX private file/source custody")
class StockBuilderCleanup(unittest.TestCase):
 @classmethod
 def setUpClass(cls):F.FullCallerBuild.setUpClass();cls.loader=F.FullCallerBuild.loader
 @classmethod
 def tearDownClass(cls):F.FullCallerBuild.tearDownClass()
 def exercise(self,phase):
  root=F.ROOT;baseline=F.allfds();source=self.loader.SourceSession(root/'agent_tools','ssh_transport');raw=source.load('ssh_transport');adapter=self.loader.Adapter(root/'agent_tools','ssh_transport',session=source);dispatch=source.load('ssh_dispatch_admission');ready=source.load('readiness');automatic=source.load('ssh_automatic_program')
  class Local:
   capabilities=frozenset({'transport'})
   def observe(self,*args):return observation
   def recover(self,*args):raise AssertionError('no recovery')
  requirements=ready.Requirements(frozenset({'transport'}),frozenset());operation=str(uuid.uuid4());observation=ready.Observation('local','local',connection='local',transport='ready',owned=True,trusted=True,integrity=True);context=ready.Context('local','local',Local(),None,deadline=time.monotonic()+10);qualified=ready.ReadyContext(operation,'local','local','local',None,None,None,requirements);admission=dispatch.Admission(root.resolve(),'inner',operation,context,qualified);token=dispatch._ACTIVE.set((admission,))
  leaf=root/'agent_tools/ssh_transport.py';original=leaf.read_bytes();plans=[];returned=[];fault=[];failure=None;argv=None;closed=None
  command=['python3','-I','-B','-c','print("PUBLIC LOCAL FIXTURE")']
  try:
   config=adapter.load_config(root);warm=adapter.build_ssh_argv(config,'inner',command=command);self.assertEqual(type(warm).__name__,'BoundInlineArgv');self.assertIsNotNone(warm.saved_plan);warm.saved_plan.close()
   self.assertIn(type(warm),source.instrumented)
   def profile(frame,event,value):
    if event=='return'and frame.f_code is automatic.bind.__code__ and value is not None and type(value).__name__=='PlannedArgv':
     plans.append(value)
     if phase=='bind-return'and not fault:leaf.write_bytes(original+b'\n# exact owned bind return drift\n');fault.append(phase)
    if event=='return'and frame.f_code is raw.build_ssh_argv.__code__ and value is not None:
     returned.append(value)
     if phase=='build-return'and not fault:leaf.write_bytes(original+b'\n# exact owned raw build return drift\n');fault.append(phase)
   sys.setprofile(profile)
   try:
    # Caller cannot own a result until this actual stock raw function returns.
    argv=raw.build_ssh_argv(config,'inner',command=command)
    # Public saved_plan property is already SourceSession-guarded after warm-up.
    plan=argv.saved_plan
    if plan is not None:plan.close()
   except BaseException as error:failure=error
   finally:sys.setprofile(None)
   self.assertEqual(fault,[phase]);self.assertTrue(plans);self.assertIsInstance(failure,ValueError)
  finally:
   sys.setprofile(None);dispatch._ACTIVE.reset(token);admission.closed=True;source.close()
   leaked=F.allfds()-baseline
   report={'phase':phase,'classWarm':True,'stockPlanCreated':bool(plans),'rawBuilderReturned':bool(returned),'callerReceivedArgv':argv is not None,'failure':None if failure is None else {'class':type(failure).__name__,'reason':str(failure)},'sourceClosed':source.closed,'extraFdCountBeforeAuxiliaryCleanup':len(leaked),'allCallerOwnedResourcesClosedBeforeAuxiliaryCleanup':not leaked}
   print('ACTUAL_STOCK_CLEANUP_FACTS',json.dumps(report,sort_keys=True),flush=True)
   try:self.assertFalse(leaked,'stock/raw-build plus public guarded saved_plan must close all resources without caller ownership of a never-returned plan')
   finally:
    # Auxiliary test ownership only, after the SAME positive cleanup oracle.
    for plan in plans:
     for owner in (plan.config_custody,plan.key_custody):
      if owner is not None:
       try:owner.close()
       except BaseException:pass
    for fd in F.allfds()-baseline:
     try:os.close(fd)
     except OSError:pass
    leaf.write_bytes(original)
 def test_actual_stock_bind_return_drift_closes_never_returned_plan(self):self.exercise('bind-return')
 def test_actual_raw_build_return_drift_closes_guarded_property_plan(self):self.exercise('build-return')

@unittest.skipUnless(COORDINATOR_POSIX,"actual POSIX private file/source custody")
class PlanOwnership(unittest.TestCase):
 @classmethod
 def setUpClass(cls):F.FullCallerBuild.setUpClass();cls.loader=F.FullCallerBuild.loader
 @classmethod
 def tearDownClass(cls):F.FullCallerBuild.tearDownClass()
 def start(self):return self.loader.SourceSession(F.ROOT/'agent_tools','ssh_transport')
 def test_unrelated_source_object_is_never_closed(self):
  source=self.start();closed=[]
  cls=type('Unrelated',(),{'__module__':source.prefix+'.ssh_transport','close':lambda self:closed.append(True)})
  value=cls();source.hold_result(value);source.close();self.assertEqual(closed,[]);self.assertTrue(source.closed)
 def test_foreign_arbitrary_closer_registration_refused(self):
  source=self.start();module=source.load('ssh_automatic_program');closed=[]
  foreign=types.SimpleNamespace(close=lambda:closed.append(True))
  try:
   with self.assertRaisesRegex(ValueError,'registration'):module.__source_plan_resources__(types.SimpleNamespace(),(foreign,foreign))
   self.assertEqual(source._plan_resources,[])
  finally:source.close()
  self.assertEqual(closed,[])
 def test_real_foreign_private_snapshot_is_not_adopted(self):
  source=self.start();module=source.load('ssh_automatic_program');helper=module._private_config();foreign=helper.PrivateConfigCustody(Path(F.FullCallerBuild.credential));fd=foreign._file
  try:
   with self.assertRaisesRegex(ValueError,'registration'):module.__source_plan_resources__(helper,(foreign,foreign))
   source.close();os.fstat(fd);self.assertFalse(foreign._closed)
  finally:foreign.close();source.close()
  with self.assertRaises(OSError):os.fstat(fd)
 def test_other_source_namespace_cannot_enroll_owners(self):
  a=self.start();b=self.start();ma=a.load('ssh_automatic_program');mb=b.load('ssh_automatic_program');helper=mb._private_config();foreign=helper.PrivateConfigCustody(Path(F.FullCallerBuild.credential));fd=foreign._file
  try:
   with self.assertRaisesRegex(ValueError,'registration'):ma.__source_plan_resources__(helper,(foreign,foreign))
   a.close();b.close();os.fstat(fd);self.assertFalse(foreign._closed)
  finally:foreign.close();a.close();b.close()
 def test_hook_tamper_refuses_without_closing_foreign_object(self):
  source=self.start();module=source.load('ssh_automatic_program');original=module.__source_plan_resources__;called=[]
  module.__source_plan_resources__=lambda *args:called.append(True)
  try:
   with self.assertRaisesRegex(ValueError,'hook_changed'):source.guard()
  finally:source.close()
  self.assertEqual(called,[])
 def test_duplicate_hook_install_refuses_preserving_original(self):
  source=self.start();module=source.load('ssh_automatic_program');original=module.__source_plan_resources__
  try:
   with self.assertRaisesRegex(ValueError,'module'):source._install_plan_owner(module)
   self.assertIs(module.__source_plan_resources__,original);source.guard()
  finally:source.close()
 def test_small_builder_path_creates_no_owned_resources(self):
  # The automatic binder's default has no hook and ordinary small argv remains plain.
  source=self.start();module=source.load('ssh_automatic_program')
  try:
   argv=['ssh','public'];self.assertIs(module.bind(None,'unused',1,(),'ssh','ssh',argv),argv);self.assertEqual(source._plan_resources,[])
  finally:source.close()
 def bind_plan(self,source):
  module=source.load('ssh_automatic_program');transport=source.load('ssh_transport');config=transport.load_config(F.ROOT)
  return module,module.bind(config,'inner',10,('python3','-I','-B','-c','print("PUBLIC")'),'ssh','ssh',['ssh','public'],force_file=True)
 def test_same_class_unrelated_snapshot_not_adopted(self):
  source=self.start();module,plan=self.bind_plan(source);owned=source._plan_resources[0][0];unrelated=type(owned)(Path(F.FullCallerBuild.credential));fd=unrelated._file
  try:
   with self.assertRaisesRegex(ValueError,'registration'):module.__source_plan_resources__(source.load('ssh_automatic_program')._private_config(),(unrelated,unrelated))
   source.close();os.fstat(fd);self.assertFalse(unrelated._closed)
  finally:unrelated.close();source.close()
 def test_normal_manual_plan_close_and_session_double_close_idempotent(self):
  source=self.start();module,plan=self.bind_plan(source);owners=[row[0]for row in source._plan_resources];self.assertEqual(len(owners),2)
  plan.close();self.assertTrue(all(owner._closed for owner in owners));source.guard();source.close();source.close();self.assertTrue(source.closed)
 def test_per_source_capture_closes_only_its_actual_plans(self):
  a=self.start();b=self.start()
  try:
   ma,pa=self.bind_plan(a);mb,pb=self.bind_plan(b);ao=[row[0]for row in a._plan_resources];bo=[row[0]for row in b._plan_resources];a.close();self.assertTrue(all(x._closed for x in ao));self.assertTrue(all(not x._closed for x in bo));b.guard();b.close();self.assertTrue(all(x._closed for x in bo))
  finally:a.close();b.close()
 def test_callback_code_tamper_refuses_but_owned_cleanup_still_closes(self):
  source=self.start();module,plan=self.bind_plan(source);owners=[row[0]for row in source._plan_resources];hook=module.__source_plan_resources__
  def outer(a,b,c):
   def unrelated(helper,resources):return a,b,c
   return unrelated
  self.assertEqual(len(hook.__closure__),3);hook.__code__=outer(1,2,3).__code__
  try:
   with self.assertRaisesRegex(ValueError,'hook_changed'):source.guard()
  finally:source.close()
  self.assertTrue(all(x._closed for x in owners))
 def test_private_close_method_tamper_cannot_redirect_disposal(self):
  source=self.start();module,plan=self.bind_plan(source);owners=[row[0]for row in source._plan_resources];called=[]
  for owner in owners:type(owner).close=lambda self:called.append(True)
  source.close();self.assertEqual(called,[]);self.assertTrue(all(x._closed for x in owners));self.assertTrue(all(len(x._fds)==0 for x in owners))
 def test_exception_before_second_owner_closes_first_without_registration(self):
  source=self.start();key=F.ROOT/'gateway.key';other=F.ROOT/'gateway.key.owned-before';key.rename(other);before=F.allfds()
  try:
   with self.assertRaises(FileNotFoundError):self.bind_plan(source)
   self.assertEqual(source._plan_resources,[])
  finally:other.rename(key);source.close()
  self.assertTrue(source.closed)

 def test_foreign_exact_name_class_spoof_is_never_closed(self):
  source=self.start();module=source.load('ssh_automatic_program');helper=module._private_config();closed=[]
  cls=type('PrivateConfigCustody',(),{'__module__':helper.__name__,'close':lambda self:closed.append(True)});foreign=cls()
  try:
   with self.assertRaisesRegex(ValueError,'registration'):module.__source_plan_resources__(helper,(foreign,foreign))
   self.assertEqual(source._plan_resources,[])
  finally:source.close()
  self.assertEqual(closed,[])

@unittest.skipUnless(COORDINATOR_POSIX,'actual POSIX private file/source custody')
class RoutineBeforeGate(unittest.TestCase):
 def test_actual_original_same_cleanup_oracles_are_red(self):
  result=subprocess.run([sys.executable,'-I','-B',str(Path(__file__).resolve()),'StockBuilderCleanup','--original'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=45,check=False)
  text=result.stdout.decode('utf-8','strict');self.assertLess(len(result.stdout),65536);self.assertEqual(result.returncode,1,text);self.assertIn('Ran 2 tests',text);self.assertIn('FAILED (failures=2)',text)
  facts=[json.loads(line.split('ACTUAL_STOCK_CLEANUP_FACTS ',1)[1])for line in text.splitlines()if 'ACTUAL_STOCK_CLEANUP_FACTS 'in line]
  self.assertEqual({row['phase']for row in facts},{'bind-return','build-return'});self.assertEqual(len(facts),2)
  for row in facts:
   self.assertTrue(row['stockPlanCreated']);self.assertTrue(row['sourceClosed']);self.assertGreater(row['extraFdCountBeforeAuxiliaryCleanup'],0);self.assertFalse(row['allCallerOwnedResourcesClosedBeforeAuxiliaryCleanup']);self.assertEqual(row['failure']['class'],'ValueError');self.assertIn('source',row['failure']['reason'].lower())
if __name__=='__main__':unittest.main(verbosity=2)
