"""Real inert gateway processes/sockets; no network, credentials or signals."""
import hashlib
import ast
import stat
import types
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from uuid import uuid4

from agent_tools import ssh_gateway_tmux_master as owner
from agent_tools import agent_test_session_observer as fixture_observer
from agent_tools import private_inventory_lock as fixture_lock

PROC = '''def proc(pid):
    need(type(pid) is int and pid > 0, 'pid')
    p=subprocess.run(['/bin/ps','-p',str(pid),'-o','uid=','-o','lstart='],capture_output=True,check=False)
    fields=p.stdout.decode().split()
    need(p.returncode == 0 and len(fields)>1 and fields[0]==str(os.getuid()),'process_owner')
    return {'pid':pid,'startTicks':int(sha(' '.join(fields).encode())[:15],16)+1}


def boot(): return '11111111-2222-3333-4444-555555555555'


'''

FAKE_SSH = r'''#!/usr/bin/env python3
import json,os,pathlib,socket,subprocess,sys,time
args=sys.argv[1:];home=pathlib.Path.home()
if '-G' in args:
 print('hostname inert.invalid\nuser owned\nport 22\nidentityfile '+str(home/'.ssh/key')+'\nuserknownhostsfile '+str(home/'.ssh/known'))
 raise SystemExit(0)
path=pathlib.Path(args[args.index('-S')+1])
if '-O' in args:
 c=socket.socket(socket.AF_UNIX);c.connect(str(path));c.sendall(b'check');print(c.recv(256).decode(),end='');raise SystemExit(0)
assert '-M' in args and '-N' in args and 'ControlPersist=no' in args and '-f' not in args
assert 'ForkAfterAuthentication=no' in args and 'ClearAllForwardings=yes' in args
answer=subprocess.run([sys.executable,'-I','-B',os.environ['SSH_ASKPASS']],capture_output=True,check=True).stdout
assert answer.rstrip(b'\n')==(home/'expected.private').read_bytes()
s=socket.socket(socket.AF_UNIX);s.bind(str(path));path.chmod(0o600);s.listen();s.settimeout(.05)
start=time.monotonic()
while time.monotonic()-start<10 and not path.with_name('inert-stop').exists():
 try:c,_=s.accept()
 except TimeoutError:continue
 c.recv(32);c.sendall(('Master running (pid='+str(os.getpid())+')\n').encode());c.close()
s.close();path.unlink();raise SystemExit(0)
'''

FAKE_TMUX = r'''#!/usr/bin/env python3
import json,os,pathlib,shlex,socket,subprocess,sys,time
@FIXTURE_SUPPORT@
args=sys.argv[1:]
if args==['-V']:print('tmux 3.4');raise SystemExit(0)
if args[0]=='_server':
 path=pathlib.Path(args[1]);name=args[2];command=shlex.split(args[3]);assert command.pop(0)=='exec'
 registry=pathlib.Path(_fixture_inputs['registry']);registry_fd=os.open(registry,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);registry_identity=_fixture_id(os.fstat(registry_fd))
 assert registry_identity==_fixture_inputs['registryIdentity']==_fixture_id(registry.stat(follow_symlinks=False))
 assert _fixture_id(pathlib.Path(_fixture_inputs['home']).stat(follow_symlinks=False))==_fixture_inputs['homeIdentity']
 assert path.parent.parent.name in ('.vct','.vct2','.vtd') and path.parent.parent.parent==pathlib.Path(_fixture_inputs['home'])
 job_fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);job_identity=_fixture_id(os.fstat(job_fd))
 intent=json.loads((path.parent/'intent.json').read_bytes())
 if path.parent.parent.name=='.vtd':
  assert set(intent)=={'version','purpose','hop','correlationId','configSha','sourceSha','ownerSha','workerSha'} and intent['version']==1 and intent['purpose']=='inert-tmux-disconnect20' and intent['hop']in('gateway','archlinux')
  assert hashlib.sha256((path.parent/'worker.py').read_bytes()).hexdigest()==intent['workerSha']
  assert hashlib.sha256((path.parent/'owner.py').read_bytes()).hexdigest()==intent['ownerSha']
  master=None;master_identity=None
 else:
  packet=intent['packet'];master=pathlib.Path(packet['masterControlPath']);master_identity=_fixture_id(master.parent.stat(follow_symlinks=False))
 s=socket.socket(socket.AF_UNIX);s.bind(str(path));path.chmod(0o600);socket_identity=_fixture_id(path.stat(follow_symlinks=False));s.listen();s.settimeout(.05)
 observer=_fixture_load('observer');manager=observer._identity(os.getpid());record_name=path.parent.parent.name[1:]+'-'+path.parent.name+'.json'
 _fixture_publish(registry_fd,record_name[:-5]+'.intent.json',{'nonce':_fixture_inputs['nonce'],'job':str(path.parent),'jobIdentity':job_identity,'manager':manager})
 child=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 pane=observer._identity(child.pid)
 assert manager is not None and pane is not None and pane['ppid']==manager['pid'] and pane['uid']==manager['uid']==os.getuid()
 record={'nonce':_fixture_inputs['nonce'],'job':str(path.parent),'jobIdentity':job_identity,'master':str(master)if master is not None else None,'masterParentIdentity':master_identity,'socketIdentity':socket_identity,'manager':manager,'pane':pane}
 record_name=path.parent.parent.name[1:]+'-'+path.parent.name+'.json';_fixture_publish(registry_fd,record_name,record)
 start=time.monotonic()
 while time.monotonic()-start<12:
  if child.poll() is not None:break
  try:c,_=s.accept()
  except TimeoutError:continue
  request=json.loads(c.recv(8192));action=request[0]
  response=name+'\n' if action=='list-sessions' else str(os.getpid())+' '+str(child.pid)+'\n'
  if path.with_name('inert-foreign').exists() and action=='list-sessions':response+='foreign\n'
  c.sendall(response.encode());c.close()
 if child.poll() is None:
  # No signals; inert SSH child stops at its own finite deadline, and the
  # unreleased worker observes only its owned fixture stop record.
  child.wait(timeout=3)
 s.close()
 try:
  if _fixture_id(path.stat(follow_symlinks=False))==socket_identity:path.unlink()
 except FileNotFoundError:pass
 assert _fixture_id(os.fstat(registry_fd))==registry_identity==_fixture_id(registry.stat(follow_symlinks=False))
 _fixture_publish(registry_fd,record_name[:-5]+'.done.json',{'nonce':_fixture_inputs['nonce'],'jobIdentity':job_identity,'manager':manager,'pane':pane,'workerExitCode':child.returncode,'originalSocketRetired':True})
 os.close(job_fd);os.close(registry_fd);raise SystemExit(0)
assert args[:2]==['-f','/dev/null'];path=pathlib.Path(args[3]);cmd=args[4:]
if cmd[0]=='new-session':
 name=cmd[cmd.index('-s')+1];command=cmd[-1]
 subprocess.Popen([sys.executable,__file__,'_server',str(path),name,command],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
 for _ in range(100):
  if path.exists():break
  time.sleep(.01)
else:
 c=socket.socket(socket.AF_UNIX);c.connect(str(path));c.sendall(json.dumps(cmd).encode());print(c.recv(4096).decode(),end='')
'''


def inert_python(source):
    """Use this test's interpreter, including under a sanitized owner PATH.

    A fixed /bin/sh trampoline also handles interpreter paths containing spaces
    without relying on platform-specific shebang argument or length rules.
    """
    first, separator, body = source.partition('\n')
    if first != '#!/usr/bin/env python3' or not separator:
        raise ValueError('unexpected_inert_python_source')
    return ("#!/bin/sh\n'''exec' " + shlex.quote(sys.executable)
            + ' -I -B "$0" "$@"\n\' \'\'\'\n' + body)


_FIXTURE_GATE = """    for _ in range(3000):
        if os.path.lexists(job / 'release.json'): break
        time.sleep(.1)
    else: return 72
"""

def fixture_worker_source(raw, nonce):
    if len(nonce)!=32 or any(c not in '0123456789abcdef'for c in nonce) or raw.count(_FIXTURE_GATE)!=1:
        raise ValueError('fixture_gate_source_shape')
    gate="""    _fixture_directory = Directory(job, True)
    _fixture_identity = identity(os.fstat(_fixture_directory.fd))
    try:
        for _ in range(3000):
            _fixture_directory.guard()
            if os.path.lexists(job / 'release.json'): break
            if os.path.lexists(job / 'fixture-stop.json'):
                try:
                    with Capture(_fixture_directory, 'fixture-stop.json', maximum=4096) as _fixture_capture:
                        _fixture_stop = value(_fixture_capture.body)
                except (OSError, ValueError):
                    _fixture_stop = None
                if _fixture_stop == {'nonce': @NONCE@, 'jobIdentity': _fixture_identity}:
                    _fixture_directory.guard()
                    if not os.path.lexists(job / 'release.json'): return 72
            time.sleep(.1)
        else: return 72
    finally:
        _fixture_directory.close()
""".replace('@NONCE@',repr(nonce))
    return raw.replace(_FIXTURE_GATE,gate)

def fixture_tmux_source(case):
    sources={}
    for role,module in(('observer',fixture_observer),('lock',fixture_lock)):
        path=Path(module.__file__).absolute();info=path.stat(follow_symlinks=False);raw=path.read_bytes()
        sources[role]={'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'generation':owner.generation(info)}
    return FAKE_TMUX.replace('@FIXTURE_SUPPORT@',_FIXTURE_TMUX_SUPPORT).replace('@FIXTURE_INPUTS@',repr({'sources':sources,'registry':str(case.fixture_registry.path),'nonce':case.fixture_nonce,'home':str(case.home),'homeIdentity':owner.identity(os.fstat(case.fixture_registry.home_directory.fd)),'registryIdentity':owner.identity(os.fstat(case.fixture_registry.directory.fd))}))

_FIXTURE_TMUX_SUPPORT = r"""
import hashlib,stat,types
_fixture_inputs=@FIXTURE_INPUTS@
def _fixture_id(info):return [info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid]
def _fixture_generation(info):return _fixture_id(info)+[info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
def _fixture_load(role):
 pin=_fixture_inputs['sources'][role];path=pathlib.Path(pin['path']);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  first=os.fstat(fd);raw=os.pread(fd,first.st_size+1,0)
  assert _fixture_generation(first)==pin['generation']==_fixture_generation(path.stat(follow_symlinks=False))==_fixture_generation(os.fstat(fd))
  assert len(raw)==first.st_size and hashlib.sha256(raw).hexdigest()==pin['sha256']
  module=types.ModuleType('_inert_fixture_'+role);module.__file__=str(path);sys.modules[module.__name__]=module;exec(compile(raw,str(path),'exec'),module.__dict__)
  return module
 finally:os.close(fd)
def _fixture_publish(directory,name,value):
 raw=json.dumps(value,sort_keys=True,separators=(',',':')).encode();temporary='.'+name+'.'+os.urandom(16).hex()+'.tmp';fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
 try:
  offset=0
  while offset<len(raw):offset+=os.write(fd,raw[offset:])
  os.fsync(fd);_fixture_load('lock')._rename_create_only(directory,temporary,name);os.fsync(directory)
 finally:os.close(fd)
"""

class FixtureChildren:
    """Only source-registered inert jobs; no signals or request-path discovery."""
    def __init__(self,home,nonce):
        self.home=Path(home);self.nonce=nonce
        self.path=self.home/'.fixture-children';self.path.mkdir(mode=0o700)
        self.directory=owner.Directory(self.path,True)
        self.home_directory=owner.Directory(self.home,True)
        self.closed=False;self.last_records=[]
    def close(self):
        if not self.closed:self.directory.close();self.home_directory.close();self.closed=True
    def records(self):
        self.directory.guard();self.home_directory.guard();records=[]
        for name in sorted(os.listdir(self.directory.fd)):
            if not name.endswith('.json') or name.endswith(('.done.json','.intent.json')):continue
            with owner.Capture(self.directory,name,maximum=16384)as captured:value=json.loads(captured.body)
            if set(value)!={'nonce','job','jobIdentity','master','masterParentIdentity','socketIdentity','manager','pane'}or value['nonce']!=self.nonce:raise ValueError('foreign_fixture_registry')
            job=Path(value['job']);master=Path(value['master'])if value['master']is not None else None
            if not job.is_absolute()or job.parent.name not in('.vct','.vct2','.vtd')or job.parent.parent!=self.home:raise ValueError('foreign_fixture_path')
            if job.parent.name=='.vtd':
                if master is not None or value['masterParentIdentity']is not None:raise ValueError('foreign_fixture_path')
            elif master is None or not master.is_relative_to(self.home)or master.name!='m':raise ValueError('foreign_fixture_path')
            for actor in(value['manager'],value['pane']):
                if type(actor)is not dict or actor.get('uid')!=os.getuid()or type(actor.get('birth'))is not str:raise ValueError('fixture_actor_generation')
            records.append((name,value))
        registered=set(os.listdir(self.directory.fd))
        for name,value in records:
            if name[:-5]+'.intent.json'not in registered:raise ValueError('fixture_original_intent_unavailable')
        for name in registered:
            if not name.endswith('.intent.json'):continue
            paired=next((value for leaf,value in records if leaf==name[:-12]+'.json'),None)
            if paired is None:raise ValueError('fixture_owner_publication_unknown')
            with owner.Capture(self.directory,name,maximum=16384)as captured:intent=json.loads(captured.body)
            if intent!={key:paired[key]for key in('nonce','job','jobIdentity','manager')}:raise ValueError('fixture_original_intent_changed')
        self.last_records=records;return records
    def finish(self,deadline_seconds=5):
        records=self.records()
        for name,value in records:
            job=Path(value['job']);master=Path(value['master'])if value['master']is not None else None
            if master is None:continue  # The fixed inert probe has its own finite gate/client cleanup.
            try:
                with owner.Directory(job,True)as directory:
                    if owner.identity(os.fstat(directory.fd))!=value['jobIdentity']:continue
                    stop=owner.canonical({'nonce':self.nonce,'jobIdentity':value['jobIdentity']})
                    try:owner.create(directory,'fixture-stop.json',stop)
                    except FileExistsError:
                        with owner.Capture(directory,'fixture-stop.json',maximum=4096)as captured:
                            if captured.body!=stop:raise ValueError('foreign_fixture_stop')
            except FileNotFoundError:pass
            try:
                with owner.Directory(master.parent,True)as directory:
                    if owner.identity(os.fstat(directory.fd))!=value['masterParentIdentity']:continue
                    try:fd=os.open('inert-stop',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory.fd)
                    except FileExistsError:pass
                    else:os.close(fd);os.fsync(directory.fd)
            except FileNotFoundError:pass
        deadline=time.monotonic()+deadline_seconds
        while True:
            complete=True;terminals=[]
            for name,value in records:
                for actor in(value['manager'],value['pane']):
                    try:
                        current=fixture_observer._identity(actor['pid'])
                    except fixture_observer.SessionObservationBlocked as error:
                        if error.args != ('session_member_changed',):
                            raise
                        # A torn identity read cannot prove exit. Check both
                        # original actors again within the same deadline.
                        complete=False
                        continue
                    if current is not None and current['birth']==actor['birth']:complete=False
                try:
                    with owner.Capture(self.directory,name[:-5]+'.done.json',maximum=16384)as captured:done=json.loads(captured.body)
                    if done!={'nonce':self.nonce,'jobIdentity':value['jobIdentity'],'manager':value['manager'],'pane':value['pane'],'workerExitCode':done.get('workerExitCode'),'originalSocketRetired':True}or type(done['workerExitCode'])is not int:raise ValueError('foreign_fixture_terminal')
                    terminals.append(done)
                except FileNotFoundError:complete=False
            if complete:self.last_closure=terminals;return
            if time.monotonic()>=deadline:raise ValueError('fixture_original_cleanup_unknown')
            time.sleep(.02)


@unittest.skipUnless(os.name == 'posix', 'POSIX fixture')
class GatewayOwnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='vct-', dir='/tmp'); self.fixture_temp=temp; self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve(); self.home.chmod(0o700)
        self.fixture_nonce=uuid4().hex; self.fixture_registry=FixtureChildren(self.home,self.fixture_nonce); self.addCleanup(self.fixture_registry.close)
        self.home_patch = mock.patch.dict(os.environ, {'HOME': str(self.home)}); self.home_patch.start(); self.addCleanup(self.home_patch.stop)
        sshdir = self.home / '.ssh'; sshdir.mkdir(mode=0o700)
        for name, raw in [('key', b'inert-private-key'), ('known', b'inert-host-key'), ('config', b'Host arch\n HostName inert.invalid\n')]:
            path = sshdir / name; path.write_bytes(raw); path.chmod(0o600)
        (self.home / 'expected.private').write_bytes(b'inert-secret'); (self.home / 'expected.private').chmod(0o600)
        self.ssh = self.home / 'ssh'; self.ssh.write_text(inert_python(FAKE_SSH)); self.ssh.chmod(0o700)
        self.tmux = self.home / 'tmux'; self.tmux.write_text(inert_python(fixture_tmux_source(self))); self.tmux.chmod(0o700)
        raw = Path(owner.__file__).read_text().replace("SSH = '/usr/bin/ssh'", 'SSH = ' + repr(str(self.ssh))).replace("TMUX = '/usr/bin/tmux'", 'TMUX = ' + repr(str(self.tmux)))
        start = raw.index('def proc(pid):'); end = raw.index('def packet(raw):', start)
        raw = raw[:start] + PROC + raw[end:]
        raw = fixture_worker_source(raw,self.fixture_nonce)
        self.raw = raw.encode()
        ns = {'subprocess': subprocess, 'os': os, 'sha': owner.sha, 'need': owner.need}; exec(PROC, ns)
        self.patches = [mock.patch.object(owner, 'SSH', str(self.ssh)), mock.patch.object(owner, 'TMUX', str(self.tmux)),
                        mock.patch.object(owner, 'proc', ns['proc']), mock.patch.object(owner, 'boot', ns['boot']),
                        mock.patch.object(owner, 'source_bytes', return_value=self.raw)]
        for patch in self.patches: patch.start(); self.addCleanup(patch.stop)
        (self.home / '.vc').mkdir(mode=0o700)
        corr = uuid4()
        self.request = {'version': 1, 'purpose': owner.PURPOSE, 'host': 'archlinux', 'correlationId': str(corr),
                        'localAuthoritySha256': 'a' * 64, 'workerSha256': owner.sha(self.raw), 'profile': 'arch',
                        'configFile': str(sshdir / 'config'), 'configuredControlPath':str(self.home / '.vc/m'),
                        'masterControlPath':str(self.home / '.vc'/('r-'+corr.hex[:15])/'m')}
        self.addCleanup(self.finish)

    def finish(self):
        try:self.fixture_registry.finish()
        except BaseException:
            # Never erase unresolved original helpers/evidence. Other cleanup
            # callbacks still run; only this owned temp directory is retained.
            self._cleanups[:]=[item for item in self._cleanups if getattr(item[0],'__self__',None)is not self.fixture_temp]
            self.fixture_temp._finalizer.detach()
            raise

    def prepare(self):
        result = owner.operate('prepare', self.request)
        self.assertEqual('prepared', result.get('state'), result)
        self.anchor = result['anchorPin']; return result

    def ready(self):
        self.prepare()
        result = owner.operate('release', self.request, self.anchor, 'inert-secret')
        self.assertEqual('released', result.get('state'), result)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            result = owner.operate('status', self.request, self.anchor)
            if result.get('state') == 'ready': return result
            time.sleep(.02)
        self.fail('ready observation unavailable: ' + str(result))

    def test_default_known_hosts_pair_pins_present_primary_and_absent_secondary(self):
        text=self.ssh.read_text().replace("str(home/'.ssh/known'))", "str(home/'.ssh/known')+' '+str(home/'.ssh/known2'))")
        self.ssh.write_text(text)
        self.ready(); (self.home/'.ssh/known2').write_bytes(b'new-unpinned-key')
        self.assertEqual('unknown',owner.operate('status',self.request,self.anchor)['state'])

    def test_control_output_is_bounded_live_with_durable_overflow(self):
        capsule=self.home/'bounded-query'; capsule.mkdir(mode=0o700)
        with mock.patch.object(owner.tempfile,'mkdtemp',return_value=str(capsule)):
            with self.assertRaises(ValueError): owner.bounded([os.sys.executable,'-c',"import os;os.write(1,b'x'*5000)"])
        self.assertLessEqual((capsule/'stdout.private').stat().st_size,4097)
        self.assertTrue((capsule/'receipt.json').exists())

    def test_canonical_85_byte_recovery_socket_supports_real_foreground_owner(self):
        # Actual native9234 packet was85 bytes: canonical recovery accepts85.
        prefix=self.home/'.vc'; suffix='/r-'+self.request['correlationId'].replace('-','')[:15]+'/m'
        component='x'*(85-len(os.fsencode(prefix))-1-len(suffix.encode()))
        self.assertTrue(component)
        base=prefix/component; base.mkdir(mode=0o700)
        old=base/('r-'+'f'*15); old.mkdir(mode=0o700)
        self.request['configuredControlPath']=str(old/'m')
        self.request['masterControlPath']=str(base/suffix.lstrip('/'))
        self.assertEqual(85,len(os.fsencode(self.request['masterControlPath'])))
        result=self.ready(); self.assertEqual(self.request['masterControlPath'],result['controlPath'])

    def test_configured_socket_appearing_after_prepare_rejects_release(self):
        self.prepare(); foreign=socket.socket(socket.AF_UNIX); self.addCleanup(foreign.close)
        foreign.bind(self.request['configuredControlPath']); Path(self.request['configuredControlPath']).chmod(0o600)
        self.assertEqual('unknown',owner.operate('release',self.request,self.anchor,'inert-secret')['state'])
        self.assertFalse((owner.paths(self.request)[2]/'release.json').exists())
        self.assertTrue(Path(self.request['configuredControlPath']).is_socket())

    def test_original_child_birth_drift_rejects_ready(self):
        self.ready(); actual=owner.proc
        job=owner.paths(self.request)[2]; pid=json.loads((job/'child.json').read_text())['process']['pid']
        def changed(observed):
            value=actual(observed)
            return {**value,'startTicks':value['startTicks']+1} if observed==pid else value
        with mock.patch.object(owner,'proc',side_effect=changed):
            self.assertEqual('unknown',owner.operate('status',self.request,self.anchor)['state'])

    def test_ready_generation_changed_during_control_check_rejects(self):
        self.ready(); actual=owner.bounded; path=owner.paths(self.request)[2]/'ready.json'
        def changed(argv,**kw):
            result=actual(argv,**kw)
            if '-O' in argv: path.write_bytes(path.read_bytes())
            return result
        with mock.patch.object(owner,'bounded',side_effect=changed):
            self.assertEqual('unknown',owner.operate('status',self.request,self.anchor)['state'])

    def test_askpass_replacement_never_chmods_foreign_symlink_target(self):
        foreign = self.home / 'foreign-helper'; foreign.write_bytes(b'foreign'); foreign.chmod(0o600)
        # Causal swap in the real staged worker exactly after durable creation.
        insertion = "\n_original_create=create\ndef create(directory,name,raw,*args,**kwargs):\n    result=_original_create(directory,name,raw,*args,**kwargs)\n    if name=='askpass.py':\n        (directory.path/name).unlink(); (directory.path/name).symlink_to(" + repr(str(foreign)) + ")\n    return result\n\n"
        raw = self.raw.replace(b"if __name__ == '__main__':", insertion.encode() + b"if __name__ == '__main__':")
        self.request['workerSha256'] = owner.sha(raw)
        with mock.patch.object(owner, 'source_bytes', return_value=raw): self.prepare()
        self.assertEqual('released', owner.operate('release', self.request, self.anchor, 'inert-secret')['state'])
        job = owner.paths(self.request)[2]; deadline = time.monotonic()+2
        while time.monotonic()<deadline and not (job/'askpass.py').is_symlink(): time.sleep(.02)
        self.assertTrue((job/'askpass.py').is_symlink())
        self.assertEqual(0o600, foreign.stat().st_mode & 0o777)
        self.assertFalse((job/'ssh-launch.intent.json').exists())

    def test_foreground_master_ready_after_client_subprocess_ends(self):
        result = self.ready()
        self.assertFalse(result['replayAllowed']); self.assertFalse(result['adoptionAllowed'])
        first = result['readyPin']
        self.assertEqual(first, owner.operate('status', self.request, self.anchor)['readyPin'])
        job = owner.paths(self.request)[2]
        launch = json.loads((job / 'ssh-launch.intent.json').read_text())
        self.assertNotIn('inert-secret', json.dumps(launch))
        self.assertNotIn('inert-secret', (job / 'stdout.private').read_text() + (job / 'stderr.private').read_text())

    def test_lost_prepare_response_is_consumed_and_never_replayed(self):
        self.prepare()
        with mock.patch.object(owner, 'tmux', side_effect=AssertionError('no duplicate')):
            self.assertEqual('unknown', owner.operate('prepare', self.request)['state'])
        self.assertEqual('prepared', owner.operate('status', self.request, self.anchor)['state'])

    def test_lost_release_response_is_observed_and_never_replayed(self):
        self.ready()
        with mock.patch.object(owner, 'tmux', side_effect=AssertionError('no duplicate')):
            self.assertEqual('unknown', owner.operate('release', self.request, self.anchor, 'inert-secret')['state'])
        self.assertEqual('ready', owner.operate('status', self.request, self.anchor)['state'])

    def test_foreign_job_is_not_replaced(self):
        _, base, job = owner.paths(self.request); base.mkdir(mode=0o700); job.mkdir(mode=0o700)
        sentinel = job / 'foreign'; sentinel.write_bytes(b'original')
        with mock.patch.object(owner, 'tmux', side_effect=AssertionError('no effect')):
            self.assertEqual('unknown', owner.operate('prepare', self.request)['state'])
        self.assertEqual(b'original', sentinel.read_bytes())

    def test_foreign_session_rejects_without_touching_default_tmux(self):
        self.prepare(); job = owner.paths(self.request)[2]
        sentinel = self.home / 'default-tmux-sentinel'; sentinel.write_bytes(b'foreign-default')
        (job / 'inert-foreign').touch()
        self.assertEqual('unknown', owner.operate('release', self.request, self.anchor, 'inert-secret')['state'])
        self.assertEqual(b'foreign-default', sentinel.read_bytes()); self.assertFalse((job / 'release.json').exists())

    def test_changed_source_after_prepare_rejects_release(self):
        self.prepare(); job = owner.paths(self.request)[2]
        (job / 'owner.py').write_bytes((job / 'owner.py').read_bytes() + b'\n')
        with mock.patch.object(owner, 'tmux', side_effect=AssertionError('no effect')):
            self.assertEqual('unknown', owner.operate('release', self.request, self.anchor, 'inert-secret')['state'])
        self.assertFalse((job / 'release.json').exists())

    def test_changed_config_after_prepare_rejects_release(self):
        self.prepare(); path = Path(self.request['configFile']); path.write_bytes(path.read_bytes())
        self.assertEqual('unknown', owner.operate('release', self.request, self.anchor, 'inert-secret')['state'])

    def test_secret_key_body_is_never_read(self):
        inode = (self.home / '.ssh/key').stat().st_ino; actual = os.pread
        def read(fd, *args):
            if os.fstat(fd).st_ino == inode: self.fail('key body read')
            return actual(fd, *args)
        with mock.patch.object(owner.os, 'pread', side_effect=read): self.prepare()

    def test_include_and_match_configs_reject_before_ssh_config_execution(self):
        Path(self.request['configFile']).write_bytes(b'Match exec "foreign-command"\n')
        with mock.patch.object(owner, 'bounded', wraps=owner.bounded) as run:
            self.assertEqual('unknown', owner.operate('prepare', self.request)['state'])
        self.assertEqual([[str(self.tmux), '-V']], [call.args[0] for call in run.call_args_list])

    def test_existing_socket_generation_change_is_unknown_no_restart(self):
        self.ready(); job = owner.paths(self.request)[2]
        path = job / 'm' if not hasattr(owner, 'master_path') else owner.master_path(self.request)
        path.chmod(0o640)
        self.assertEqual('unknown', owner.operate('status', self.request, self.anchor)['state'])

    def test_master_end_retains_terminal_without_restart(self):
        self.ready(); job = owner.paths(self.request)[2]
        path = job / 'm' if not hasattr(owner, 'master_path') else owner.master_path(self.request)
        (path.parent / 'inert-stop').touch()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not (job / 'terminal.json').exists(): time.sleep(.02)
        result = owner.operate('status', self.request, self.anchor)
        self.assertEqual('ended', result.get('state'), result); self.assertEqual(0, result['exitCode'])
        self.assertEqual('unknown', owner.operate('prepare', self.request)['state'])

    def test_extra_command_input_rejected(self):
        self.request['command'] = ['foreign']
        self.assertEqual('unknown', owner.operate('prepare', self.request)['state'])

    def test_missing_tmux_returns_typed_blocked_without_creating_job(self):
        with mock.patch.object(owner, 'availability', return_value={'available':False,'nativeActionAllowed':False}):
            result = owner.operate('prepare', self.request)
        self.assertEqual('blocked', result.get('state'), result)
        self.assertEqual('tmux_unavailable', result.get('reason'))
        self.assertFalse(owner.paths(self.request)[2].exists())
