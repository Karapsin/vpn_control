"""Actual private enrollment-bootstrap writer/closure regression; no main/contact."""
import ast
from dataclasses import asdict
import errno
import hashlib
import os
from pathlib import Path
import json
import sys
import tempfile
import unittest
from agent_tools import native_review_source_closure as custody
from agent_tools import readiness

FIXTURE=Path(__file__).parent/'fixtures/nf5_enrollment_orchestration'
FIXED=FIXTURE/'bootstrap-c5828-fixed.source'
IMPLEMENTATION=FIXED
BEFORE=FIXTURE/'bootstrap-719cf-before.source'
POSIX=hasattr(os,'O_DIRECTORY')and hasattr(os,'O_NOFOLLOW')

EXPECTED_BEFORE_SHA='719cfbd391b77898f5bb6de856e042dad2dbb10f1bad677c15e298d122f873e2'
EXPECTED_FIXED_SHA='c5828daf0e6438f88d47138acfa6bce0176d2fd7770c4f04e4e75548836c2cdf'

def verified_fixture(path):
    provenance=json.loads((FIXTURE/'PROVENANCE.json').read_bytes())
    sources={}
    for role,source,expected in [('before',BEFORE,EXPECTED_BEFORE_SHA),('fixed',FIXED,EXPECTED_FIXED_SHA)]:
        if provenance[role]['path']!=source.name or provenance[role]['sha256']!=expected:
            raise AssertionError('Historical orchestration provenance changed: '+role)
        raw=source.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=expected:
            raise AssertionError('Historical orchestration source changed: '+role)
        sources[source]=raw
    if path not in sources:raise AssertionError('Unreviewed orchestration fixture')
    return sources[path]

def fixture_namespace(path):
    # Execute exactly the authenticated whole bytes; no reread, main or contact.
    namespace={'__name__':'_nf5_orchestration_fixture','__file__':str(path)}
    exec(compile(verified_fixture(path),str(path),'exec'),namespace)
    return namespace

class ExpectedSerializationBoundary(BaseException):
    """Observed actual serialized bytes before an unavailable OS writer; never native-write success."""

def actual_write_bytes(function,path,value):
    if hasattr(os,'O_NOFOLLOW'):
        function(path,value)
        return path.read_bytes()
    # Exact actual code and unique open line, before unavailable flags are evaluated.
    raw=verified_fixture(IMPLEMENTATION)
    node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)and n.name=='write_new')
    opens=[n.lineno for n in node.body if isinstance(n,ast.Assign)and isinstance(n.value,ast.Call)
           and isinstance(n.value.func,ast.Attribute)and isinstance(n.value.func.value,ast.Name)
           and n.value.func.value.id=='os'and n.value.func.attr=='open']
    if len(opens)!=1:raise AssertionError('Actual writer open frontier changed')
    expected=compile(raw,str(IMPLEMENTATION),'exec')
    actual=next(c for c in expected.co_consts if isinstance(c,type(function.__code__))and c.co_name=='write_new')
    if function.__code__!=actual:raise AssertionError('Actual writer code differs from authenticated whole fixture')
    retained=[]
    def trace(frame,event,arg):
        if frame.f_code is function.__code__ and event=='line'and frame.f_lineno==opens[0]:
            body=frame.f_locals.get('raw')
            if type(body)is not bytes:raise AssertionError('Actual serialized bytes absent')
            retained.append(body)
            raise ExpectedSerializationBoundary()
        return trace
    previous=sys.gettrace()
    try:
        sys.settrace(trace)
        try:function(path,value)
        except ExpectedSerializationBoundary:pass
        else:raise AssertionError('Expected exact pre-open serialization boundary not reached')
    finally:sys.settrace(previous)
    if len(retained)!=1:raise AssertionError('Actual serialized bytes not retained once')
    return retained[0]

class Serializer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Actual whole-script definitions, stdlib-only nonmain loading.
        # No SDK contact function or main is invoked and no input/credential file is opened.
        cls.impl=fixture_namespace(IMPLEMENTATION)
    def test_genuine_observation_frozensets_serialize_facts(self):
        observation=readiness.Observation(target='owned-fixture',machine='owned-machine',transport='ready',idle_blockers=frozenset({'windows_idle_not_qualified'}))
        value={'state':'ready','observation':asdict(observation)}
        import json
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp).resolve()/'result.json'
            try:raw=actual_write_bytes(self.impl['write_new'],p,value)
            except TypeError as error:self.fail('Actual observation return must serialize: '+str(error))
            decoded=json.loads(raw);self.assertEqual(decoded['observation']['idle_blockers'],['windows_idle_not_qualified']);self.assertEqual(decoded['observation']['idle_visibility'],[])
            self.assertEqual(decoded['observation']['target'],observation.target);self.assertEqual(decoded['state'],'ready')
    def test_plain_data_remains_exact(self):
        import json
        value={'false':False,'null':None,'rows':[1,2],'state':'ready'}
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp).resolve()/'plain.json';raw=actual_write_bytes(self.impl['write_new'],p,value);self.assertEqual(json.loads(raw),value)
    def test_unknown_objects_refuse(self):
        with tempfile.TemporaryDirectory()as tmp:
            with self.assertRaises(TypeError):self.impl['write_new'](Path(tmp).resolve()/'unknown.json',{'value':object()})

@unittest.skipUnless(POSIX,'Actual POSIX SDK Held; Windows owns a separate custodian')
class Closure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.impl=fixture_namespace(IMPLEMENTATION)
        cls.fixed=fixture_namespace(FIXED)
        expr=None
        for n in ast.walk(ast.parse(verified_fixture(BEFORE))):
            if isinstance(n,ast.Dict):
                for key,value in zip(n.keys,n.values):
                    if isinstance(key,ast.Constant)and key.value=='RootHolderFdsRemaining':expr=value
        if expr is None:raise AssertionError('Actual before closure expression absent')
        cls.before_expr=compile(ast.Expression(expr),str(BEFORE),'eval')
    def observe(self,holder,snapshot,known):
        if IMPLEMENTATION==BEFORE:
            remaining=eval(self.before_expr,{'root_holder':holder})
            return{'allOriginalClosed':known and not remaining,'originalFdsRemaining':remaining}
        return self.impl['observe_owned_fds'](snapshot,known)
    def snapshot(self,holder):return self.fixed['snapshot_owned_fds'](holder.fds)
    def test_genuine_empty_held(self):
        holder=custody._Held();snapshot=self.snapshot(holder);holder.close();self.assertTrue(self.observe(holder,snapshot,True)['allOriginalClosed'])
    def test_genuine_closed_fds_with_retained_numbers(self):
        with tempfile.TemporaryDirectory()as tmp:
            path=Path(tmp).resolve()/'data';path.write_bytes(b'owned')
            holder=custody._Held();attempted=False
            try:
                holder.read(str(path),hashlib.sha256(b'owned').hexdigest());snapshot=self.snapshot(holder);numbers=list(holder.fds);self.assertTrue(numbers)
                attempted=True;holder.close()
                for number in numbers:
                    with self.assertRaises(OSError)as error:os.fstat(number)
                    self.assertEqual(error.exception.errno,errno.EBADF)
                observed=self.observe(holder,snapshot,True);self.assertTrue(observed['allOriginalClosed'],'Remembered SDK numbers do not prove live original handles');self.assertEqual(observed['originalFdsRemaining'],[])
            finally:
                if not attempted:holder.close()
    def test_genuine_live_held_refuses_closed_claim(self):
        with tempfile.TemporaryDirectory()as tmp:
            path=Path(tmp).resolve()/'data';path.write_bytes(b'live');holder=custody._Held()
            try:
                holder.read(str(path),hashlib.sha256(b'live').hexdigest());observed=self.observe(holder,self.snapshot(holder),False);self.assertFalse(observed['allOriginalClosed']);self.assertTrue(observed['originalFdsRemaining'])
            finally:holder.close()
    def test_known_close_number_reused_for_different_inode(self):
        with tempfile.TemporaryDirectory()as tmp:
            path=Path(tmp).resolve()/'old';path.write_bytes(b'old');other=Path(tmp).resolve()/'new';other.write_bytes(b'new');holder=custody._Held();attempted=False;reused=None
            try:
                holder.read(str(path),hashlib.sha256(b'old').hexdigest());snapshot=self.snapshot(holder);target=holder.fds[-1];attempted=True;holder.close()
                reused=os.open(other,os.O_RDONLY)
                if reused!=target:os.dup2(reused,target);os.close(reused);reused=target
                self.assertTrue(self.observe(holder,snapshot,True)['allOriginalClosed'],'Known closed original is not reopened by descriptor-number reuse')
            finally:
                if reused is not None:os.close(reused)
                if not attempted:holder.close()
    def test_unknown_close_refuses_empty_liveness_claim(self):
        holder=custody._Held();holder.close();self.assertFalse(self.observe(holder,[],False)['allOriginalClosed'])

class CausalBeforeTests(unittest.TestCase):
    def actual_cases(self,implementation,cases):
        global IMPLEMENTATION
        original=IMPLEMENTATION
        absent=object()
        attrs={(case,name):getattr(case,name,absent)for case in cases for name in ('impl','fixed','before_expr')}
        result=unittest.TestResult()
        try:
            IMPLEMENTATION=implementation
            # Explicit original classes exclude this causal class: no recursion or mirrored assertions.
            suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case)for case in cases)
            suite.run(result)
        finally:
            IMPLEMENTATION=original
            for (case,name),value in attrs.items():
                if value is absent:
                    if name in case.__dict__:delattr(case,name)
                else:setattr(case,name,value)
        return result
    def assert_actual(self,result,expected,skipped,count):
        self.assertEqual(count,result.testsRun)
        self.assertEqual([],result.errors)
        self.assertEqual(len(expected),len(result.failures))
        self.assertEqual(expected,{case.id()for case,_ in result.failures})
        self.assertEqual(skipped,{case.id()for case,_ in result.skipped})
    def test_same_eight_oracles_fail_only_the_designated_platform_defects(self):
        serializer_id=Serializer.__module__+'.Serializer.'
        closure_id=Closure.__module__+'.Closure.'
        serializer_failure={serializer_id+'test_genuine_observation_frozensets_serialize_facts'}
        fd_failures={closure_id+'test_genuine_closed_fds_with_retained_numbers',
                     closure_id+'test_known_close_number_reused_for_different_inode'}
        skipped=set()if POSIX else{closure_id+n for n in unittest.defaultTestLoader.getTestCaseNames(Closure)}
        expected=serializer_failure|fd_failures if POSIX else serializer_failure
        result=self.actual_cases(BEFORE,(Serializer,Closure))
        self.assert_actual(result,expected,skipped,8)
        # Controlled actual API absence, without fake flags or mocked JSON/native outcomes.
        marker=object();flag=getattr(os,'O_NOFOLLOW',marker);previous=sys.gettrace()
        try:
            if flag is not marker:del os.O_NOFOLLOW
            absent_before=self.actual_cases(BEFORE,(Serializer,))
            self.assert_actual(absent_before,serializer_failure,set(),3)
            absent_fixed=self.actual_cases(FIXED,(Serializer,))
            self.assert_actual(absent_fixed,set(),set(),3)
            self.assertIs(sys.gettrace(),previous)
        finally:
            if flag is not marker:os.O_NOFOLLOW=flag
        print(json.dumps({'routineCausal':'nf5-authentic-before','testsRun':result.testsRun,
                          'designatedFailureIds':sorted(expected),'errors':len(result.errors),'skips':len(result.skipped),
                          'absentNoFollowSerializerBeforeFailures':len(absent_before.failures),
                          'absentNoFollowSerializerFixedFailures':len(absent_fixed.failures),
                          'absentNoFollowMeaning':'serialization-decision-only-before-own-open; not Windows nofollow-writer or FD qualification',
                          'beforeSha256':EXPECTED_BEFORE_SHA,'fixedSha256':EXPECTED_FIXED_SHA},sort_keys=True))

if __name__=='__main__':
    import sys
    if '--before' in sys.argv:IMPLEMENTATION=BEFORE;sys.argv.remove('--before')
    unittest.main()
