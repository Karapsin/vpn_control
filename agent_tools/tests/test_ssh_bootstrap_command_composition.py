"""Portable authenticated native-failure command projections against current SSH consumer. No contact/API replacement."""
from __future__ import annotations
import ast,base64,dataclasses,hashlib,json,os,pathlib,re,shlex,subprocess,sys,tempfile,types,unittest
HERE=pathlib.Path(__file__).parent
FIXTURES=HERE/'fixtures/ssh_bootstrap_command'
PROVENANCE_RAW=(FIXTURES/'provenance.json').read_bytes()
assert len(PROVENANCE_RAW)==1633 and hashlib.sha256(PROVENANCE_RAW).hexdigest()=='6320c3d2e6b5ade792ae2b2f95abc794919eb197f957560e9233ad231d3705ce'
PROVENANCE=json.loads(PROVENANCE_RAW)
assert type(PROVENANCE.get('schemaVersion'))is int and PROVENANCE['schemaVersion']==1
RAW_FIXTURES={key:(FIXTURES/PROVENANCE[key]['fixture']).read_bytes()for key in ['before','fixed','case']}
for key,data in RAW_FIXTURES.items():
    pin=PROVENANCE[key];assert len(data)==pin['fixtureBytes'] and hashlib.sha256(data).hexdigest()==pin['fixtureSha256']
BEFORE=RAW_FIXTURES['before'];FIXED=RAW_FIXTURES['fixed']
EXPECTED_BEFORE="command=['python3','-I','-B','-c',bootstrap.decode('ascii')]"
EXPECTED_FIXED="command=['python3','-I','-B','-c','exec('+repr(bootstrap.decode('ascii'))+')']"
for data,expected in [(BEFORE,EXPECTED_BEFORE),(FIXED,EXPECTED_FIXED)]:assert ast.dump(ast.parse(data),include_attributes=False)==ast.dump(ast.parse(expected),include_attributes=False)
TRANSPORT_RAW=(HERE.parent/'ssh_transport.py').read_bytes()
tree=ast.parse(TRANSPORT_RAW)
wanted={'SshConfigError','SshHost','SshConfig','_string','_route_hosts','_selection_module','_dispatch_binding','_build_ssh_argv','build_ssh_argv'}
constants={'DEFAULT_TIMEOUT_SECONDS','MAX_TIMEOUT_SECONDS','MAX_ROUTE_HOSTS','_CONTROL_RE'}
nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))and n.name in wanted or isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id in constants for t in n.targets)]
module=types.ModuleType('_private_v5_e380_contract');module.__file__=str(HERE.parent/'ssh_transport.py');sys.modules[module.__name__]=module
module.__dict__.update(dataclass=dataclasses.dataclass,field=dataclasses.field,re=re,os=os,sys=sys,Path=pathlib.Path,PurePosixPath=pathlib.PurePosixPath,shlex=shlex)
future=ast.ImportFrom(module='__future__',names=[ast.alias(name='annotations')],level=0)
exec(compile(ast.fix_missing_locations(ast.Module(body=[future,*nodes],type_ignores=[])),module.__file__,'exec',dont_inherit=True),module.__dict__)
BOOT=RAW_FIXTURES['case']
TARGET=BEFORE if '--original'in sys.argv else FIXED
def command(raw):
    nodes=[n for n in ast.walk(ast.parse(raw))if isinstance(n,ast.Assign)and any(isinstance(x,ast.Name)and x.id=='command'for x in n.targets)]
    if len(nodes)!=1:raise AssertionError('authenticated command assignment ambiguous')
    space={'bootstrap':BOOT};exec(compile(ast.Module(body=nodes,type_ignores=[]),'<authenticated-portable-command-composition>','exec',dont_inherit=True),space)
    return space['command']
class BeforeRouteLookup(BaseException):pass
class BeforeBinding(BaseException):pass
class LiteralExecDenied(BaseException):pass
class SingleLineContractTests(unittest.TestCase):
    def setUp(self):
        self.modules_before=frozenset(sys.modules)
        self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name)
        Host=module.SshHost
        self.config=module.SshConfig(self.root,{'archlinux':Host('archlinux','unused-inner',22,'fixture',self.root/'inner.key',pathlib.PurePosixPath('/home/fixture/.ssh/known_hosts'),transport='nested',gateway='gateway',remote_host_alias='archlinux',remote_control_path=pathlib.PurePosixPath('/tmp/vpn-channel-0123456789abcdef0123456789abcdef/m'),remote_config_file=pathlib.PurePosixPath('/home/fixture/.ssh/config')),'gateway':Host('gateway','gateway.example.invalid',2222,'fixture',self.root/'gateway.key',self.root/'known_hosts')})
    def tearDown(self):sys.settrace(None);self.tmp.cleanup()
    def test_actual_build_contract_accepts_actual_caller_command_to_before_route_lookup(self):
        (self.root/'.rag_index/ssh-channel-selection').mkdir(parents=True)
        calls=[]
        def trace(frame,event,arg):
            if event=='call'and frame.f_code is module._selection_module.__code__:
                calls.append({'boundary':'before route module lookup, therefore before first native-route status','functionCodeSha256':hashlib.sha256(frame.f_code.co_code).hexdigest()});raise BeforeRouteLookup
            return None
        sys.settrace(trace)
        with self.assertRaises(BeforeRouteLookup):module.build_ssh_argv(self.config,'archlinux',command=command(TARGET))
        self.assertEqual(len(calls),1)
    def test_real_configured_two_hop_codec_quotes_and_full_bound_before_binding(self):
        captured=[]
        def trace(frame,event,arg):
            if event=='call'and frame.f_code is module._dispatch_binding.__code__:
                parent=frame.f_back;self.assertIs(parent.f_code,module.build_ssh_argv.__code__);captured.append(parent.f_locals['argv']);raise BeforeBinding
            return None
        sys.settrace(trace)
        with self.assertRaises(BeforeBinding):module.build_ssh_argv(self.config,'archlinux',command=command(FIXED))
        argv=captured[0];size=sum(len(p.encode())+1 for p in argv);largest=max(len(p.encode())+1 for p in argv)
        self.assertLessEqual(size,60000);self.assertLess(largest,131072)
        inner=shlex.split(argv[-1]);roundtrip=shlex.split(inner[-1]);self.assertEqual(roundtrip,command(FIXED))
        print('CURRENT_CONSUMER_TWO_HOP_CONFIGURED_CODEC_BYTES',size,'LARGEST_PART',largest,'SYNTHETIC_CONTEXT_NO_ADMISSION')
    def test_inner_literal_exact_bytes_and_no_physical_control_characters(self):
        actual=command(FIXED);self.assertEqual(actual[:4],['python3','-I','-B','-c']);self.assertIsNone(module._CONTROL_RE.search(actual[-1]))
        captured=[]
        def deny(inner):
            captured.append(inner);self.assertIs(type(inner),str);self.assertEqual(inner.encode('ascii'),BOOT);raise LiteralExecDenied
        with self.assertRaises(LiteralExecDenied):exec(compile(actual[-1],'<actual-one-line-carrier>','exec',dont_inherit=True),{'exec':deny})
        self.assertEqual(len(captured),1);self.assertEqual(hashlib.sha256(captured[0].encode()).hexdigest(),PROVENANCE['case']['fixtureSha256'])
    def test_consumer_contract_stays_strict_for_control_characters(self):
        for control in ['\n','\r','\0','\t','\x7f']:
            with self.subTest(control=repr(control)):
                with self.assertRaises(module.SshConfigError):module.build_ssh_argv(self.config,'archlinux',command=['python3','-c','safe'+control+'unsafe'])
    def test_routine_original_red_gate_same_current_consumer_oracle(self):
        target='SingleLineContractTests.test_actual_build_contract_accepts_actual_caller_command_to_before_route_lookup'
        result=subprocess.run([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),target,'--original'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=False)
        self.assertLessEqual(len(result.stdout)+len(result.stderr),65536)
        text=(result.stdout+result.stderr).decode('utf-8','strict')
        self.assertEqual(result.returncode,1,text)
        self.assertIn('Ran 1 test',text);self.assertIn('FAILED (errors=1)',text)
        self.assertEqual(text.count('ERROR: '),1,text)
        self.assertIn('ERROR: test_actual_build_contract_accepts_actual_caller_command_to_before_route_lookup',text)
        self.assertIn('_private_v5_e380_contract.SshConfigError: SSH command must be a non-empty sequence of safe strings.',text)
        guard=next(n for n in ast.walk(ast.parse(TRANSPORT_RAW))if isinstance(n,ast.Raise)and isinstance(n.exc,ast.Call)and n.exc.args and isinstance(n.exc.args[0],ast.Constant)and n.exc.args[0].value=='SSH command must be a non-empty sequence of safe strings.')
        self.assertIn('line '+str(guard.lineno)+', in _build_ssh_argv',text)
        self.assertNotIn('FAILED (failures=',text)
    def test_no_canonical_runtime_or_source_session_reached(self):
        self.assertFalse(any(n.startswith('_vpn_source_')and n not in self.modules_before for n in sys.modules));self.assertFalse(any((n=='agent_tools'or n.startswith('agent_tools.'))and n not in self.modules_before for n in sys.modules))
if __name__=='__main__':
    if '--original'in sys.argv:sys.argv.remove('--original')
    unittest.main(verbosity=2)
