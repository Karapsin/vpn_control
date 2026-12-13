"""Generated SSH callers execute real fixed remote owner and reconnect it."""
from contextlib import ExitStack
import hashlib
import errno
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import py_compile
import signal
import socket
import sys
import tempfile
import time
import unittest
import uuid

from agent_tools import durable_remote_job as jobs
from agent_tools import ssh_channel_keeper_entry as keeper
from agent_tools import ssh_program_execution as subject
from agent_tools import source_module_loader as loader
from agent_tools import readiness_ssh_master as master
from unittest import mock
from agent_tools.tests import test_ssh_program_execution as legacy
SOURCE_ROOT = legacy.SOURCE_ROOT


def _await_published_master(root, host, prior_ready, deadline, *, config=None, pause=time.sleep):
    directory = master._path(root, host)
    while time.monotonic() < deadline:
        # Observe a new ready record before trying the lock. Taking the
        # writer's lock earlier could interfere with the recovery start.
        if set(directory.glob('*.ready.json')) - prior_ready:
            with ExitStack() as reader:
                try:
                    reader.enter_context(master.locked(root, host))
                except BlockingIOError:
                    pass
                else:
                    published = set(directory.glob('*.ready.json')) - prior_ready
                    if len(published) != 1:
                        raise AssertionError('expected one new ready master generation')
                    current = master.status(root, host, config)
                    if current['state'] != 'ready' or directory / (current['recoveryId'] + '.ready.json') not in published:
                        raise AssertionError('current master differs from completed ready publication')
                    return current
        pause(min(.02, max(0, deadline - time.monotonic())))
    raise AssertionError('replacement master did not publish ready within the recovery budget')


@unittest.skipUnless(os.name == 'posix', 'POSIX private generation custody')
class MasterPointerPublicationTests(unittest.TestCase):
    def test_ready_master_observation_waits_for_pointer_publication_owner(self):
        from agent_tools.tests.test_ssh_acceptance_master_polling import ActualMasterPolling

        def exercise(guarded):
            fixture = ActualMasterPolling('runTest')
            try:
                fixture.setUp()
                fixture.publish('a' * 64)
                prior_ready = set(fixture.journal.glob('*.ready.json'))
                pointer = fixture.journal / 'current.json'
                before = pointer.stat()
                read = os.read
                rotations_during_read = []
                waits = []
                successor = []
                with ExitStack() as writer:
                    writer.enter_context(master.locked(fixture.root, 'controlled'))

                    def publish():
                        successor.append(fixture.publish('b' * 64))

                    def read_during_publication(fd, count):
                        raw = read(fd, count)
                        info = os.fstat(fd)
                        if (info.st_dev, info.st_ino) == (before.st_dev, before.st_ino) and not successor:
                            publish()
                            self.assertNotEqual(before.st_ino, pointer.stat().st_ino)
                            rotations_during_read.append(os.fstat(fd).st_nlink)
                        return raw

                    def complete_publication(_):
                        if not successor:
                            # No observer may acquire the writer's lock while
                            # the actual replacement has no ready record.
                            waits.append('no ready record')
                            publish()
                        else:
                            waits.append('publisher still held')
                            writer.close()

                    with mock.patch.object(os, 'read', side_effect=read_during_publication):
                        if not guarded:
                            with self.assertRaisesRegex(ValueError, '^private generation changed$'):
                                fixture.status()
                            self.assertEqual([0], rotations_during_read)
                        else:
                            current = _await_published_master(
                                fixture.root, 'controlled', prior_ready, time.monotonic() + 5,
                                config=fixture.config, pause=complete_publication)
                            self.assertEqual(['no ready record', 'publisher still held'], waits)
                            self.assertEqual([], rotations_during_read)
                            self.assertEqual(('ready', 'b' * 64, successor[0].pid),
                                             (current['state'], current['recoveryId'], current['child']['pid']))
                            self.assertEqual(keeper.actor(successor[0].pid), current['child']['actor'])
                self.assertEqual('b' * 64, fixture.status()['recoveryId'])
            finally:
                fixture.doCleanups()

        exercise(False)
        exercise(True)


@unittest.skipUnless(os.name == 'posix', 'POSIX generated remote owner')
class DurableProgramExecutionTests(unittest.TestCase):
    def setUp(self):
        legacy.ProgramExecutionTests.setUp(self)
        previous_tempdir=tempfile.tempdir
        tempfile.tempdir=str(self.peer.peer)
        self.addCleanup(setattr,tempfile,'tempdir',previous_tempdir)
        peer_source=Path(__file__).parent/'fixtures/program_readiness/ssh_peer.source'
        binary=self.root/'bin/ssh'
        binary.write_text('#!'+sys.executable+'\n'+peer_source.read_text());binary.chmod(0o700)
        self.remote_socket=self.root/'remote.sock'
        endpoint=Path(__file__).parent/'fixtures/program_readiness/remote_endpoint.source'
        if self._testMethodName == 'test_actual_dead_owned_master_recovery_before_red_current_original_job_green':
            endpoint = self.counter_endpoint(endpoint)
        remote_process=subprocess.Popen([sys.executable,'-B',str(endpoint),str(self.remote_socket)],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def close_remote():
            if remote_process.poll() is None:remote_process.terminate()
            remote_process.wait(timeout=5)
        self.addCleanup(close_remote)
        deadline=time.monotonic()+5
        while not self.remote_socket.exists() and time.monotonic()<deadline:time.sleep(.01)
        self.assertTrue(self.remote_socket.exists())
        environment=mock.patch.dict(os.environ,{'VC_PROGRAM_READINESS_LOG':str(self.peer.log),
                                               'VC_PROGRAM_REMOTE_ENDPOINT':str(self.remote_socket),
                                               'VC_PROGRAM_MASTER_REJECT':str(self.root/'reject-master')})
        environment.start();self.addCleanup(environment.stop)
        self.addCleanup(self.close_masters)
        # Capture the real transitive implementation, changing only the fixed
        # SSH executable pathname in a private owned source fixture. Production
        # readiness, journals, source custody and socket protocol are unchanged.
        self.qualified_source=self.root/'qualified-source'
        proxy=loader.Adapter(SOURCE_ROOT/'agent_tools','ssh_program_execution')
        try:
            proxy._module.transport._automatic_module()
            proxy._session.held.read(str(SOURCE_ROOT/'agent_tools/private_config_custody.py'),
                                    proxy._module.automatic_program._PRIVATE_CONFIG_SHA)
            for name,(_,generation,digest,raw) in proxy._session.held.files.items():
                relative=Path(name).relative_to(SOURCE_ROOT)
                path=self.qualified_source/relative;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(raw)
        finally:proxy.close()
        transport_source=self.qualified_source/'agent_tools/ssh_transport.py'
        original=transport_source.read_text()
        needle="return ['/usr/bin/ssh', '-F', '/dev/null'"
        self.assertEqual(1,original.count(needle))
        transport_source.write_text(original.replace(needle,"return ["+repr(str(binary))+", '-F', '/dev/null'",1))

    def counter_endpoint(self, endpoint):
        # Retain only operation/mode from the actual fixed receiver carrier.
        # The owned endpoint still executes the original command unchanged.
        self.counter_wire_log = self.root / 'counter-wire-log'
        original = endpoint.read_text()
        anchor = "   if command[0]=='python3':command[0]=sys.executable"
        observer = f"""
   if command[:4]==['python3','-I','-B','-c'] and command[4].startswith('exec('):
    from ast import literal_eval
    payload=literal_eval(command[4][5:-1])
    header=payload.splitlines()[0]
    if header.startswith('PARAMETERS='):
     parameters=literal_eval(header.removeprefix('PARAMETERS='))
     if parameters.get('mode') in ('submit','observe'):
      with open({str(self.counter_wire_log)!r},'a') as log:
       log.write(json.dumps({{'operationId':parameters['operationId'],'mode':parameters['mode']}})+'\\n')
"""
        self.assertEqual(1, original.count(anchor))
        owned = self.root / 'counter-endpoint.py'
        owned.write_text(original.replace(anchor, observer + anchor))
        return owned

    def close_masters(self):
        path=self.root/master.GROUP/'explicit-peer'
        if not path.exists():return
        for record in path.glob('*.child.json'):
            actor=json.loads(record.read_bytes())['actor']
            try:
                if keeper.actor(actor['pid'])==actor:os.kill(actor['pid'],signal.SIGTERM)
            except (OSError,ValueError):pass

    request = legacy.ProgramExecutionTests.request
    observe = legacy.ProgramExecutionTests.observe
    def terminal(self,deadline=15):
        end=time.monotonic()+deadline
        while time.monotonic()<end:
            result=self.observe()
            if result['state']=='terminal':return result
            if result['state']=='unknown' and (self.directory()/'owner-closed.json').exists():
                self.fail('Original owner closed without verified terminal: '+json.dumps(result))
            time.sleep(.03)
        self.fail('Original owner did not reach terminal: '+json.dumps(self.observe()))

    raw = legacy.ProgramExecutionTests.raw

    def start(self, request, source_root=SOURCE_ROOT, *, deadline=None):
        module = loader
        if source_root == SOURCE_ROOT:source_root=self.qualified_source
        if source_root != SOURCE_ROOT:
            name = '_durable_before_loader_' + uuid.uuid4().hex
            spec = importlib.util.spec_from_file_location(name, source_root / 'agent_tools/source_module_loader.py')
            module = importlib.util.module_from_spec(spec);sys.modules[name] = module
            self.addCleanup(sys.modules.pop, name, None);spec.loader.exec_module(module)
        proxy = module.Adapter(source_root / 'agent_tools', 'ssh_program_execution')
        try:
            return proxy.start(self.root, 'explicit-peer', request, source_context=proxy._session,
                               **({} if deadline is None else {'deadline': deadline}))
        finally:
            proxy.close()

    def directory(self):
        return self.root / '.rag_index/ssh-program-execution' / self.operation

    def clean_remote_root(self):
        packet_file = self.directory() / 'remote-admission.json'
        if packet_file.exists():
            packet = json.loads(packet_file.read_bytes())
            root = Path(packet['remoteRoot'])
            self.assertEqual(tuple(packet['generation']), jobs.root_generation(root))
            if (root/self.operation/'owner.json').exists():
                binding=jobs.MachineBinding.from_dict(packet['binding'])
                deadline=time.monotonic()+8
                while time.monotonic()<deadline:
                    status=jobs.observe(root,self.operation,binding,generation=tuple(packet['generation']))
                    if status['state']=='terminal':break
                    time.sleep(.02)
                self.assertEqual('terminal',status['state'])
            shutil.rmtree(root)

    def test_default_new_program_uses_durable_receipt_semantics_and_private_streams(self):
        request = self.request("import __main__,json,os,pickle,sys\nclass Sample: pass\nassert __main__.Sample is Sample\nassert type(pickle.loads(pickle.dumps(Sample()))) is Sample\nprint(json.dumps({'argv':sys.argv,'cwd':os.getcwd()}))\nsys.stderr.write('retained stderr\\n')\nraise SystemExit(255)", ['space value', 'Ω'])
        self.start(request)
        self.addCleanup(self.clean_remote_root)
        result = self.terminal()
        self.assertEqual(255, result['exitCode'])
        self.assertEqual(1, result['durableProtocol'])
        self.assertEqual(['-c', 'space value', 'Ω'], json.loads(self.raw('stdout'))['argv'])
        self.assertEqual(str(self.root), json.loads(self.raw('stdout'))['cwd'])
        self.assertEqual(b'retained stderr\n', self.raw('stderr'))
        self.assertEqual(self.operation, result['remoteOperationId'])
        count=len(self.peer.events())
        self.assertGreaterEqual(count,2)
        self.assertEqual(result, self.start(request))
        self.assertEqual(count,len(self.peer.events()))

    def test_expired_initial_caller_deadline_has_no_remote_or_job_admission(self):
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, 'readiness_deadline') as refused:
            self.start(self.request("raise AssertionError('must never execute')"), deadline=started-.01)
        self.assertEqual(self.operation, refused.exception.operation_identity)
        self.assertLess(time.monotonic()-started, 5)
        self.assertFalse(self.peer.events())
        self.assertFalse(self.directory().exists())
        self.assertFalse((self.root/master.GROUP/'explicit-peer').exists())

    def test_durable_large_generated_source_uses_saved_transfer_and_original_semantics(self):
        source="PADDING="+repr("Ω'\\\""*14000)+"\nimport json,os,sys\nprint(json.dumps({'argv':sys.argv,'cwd':os.getcwd()}))\n"
        request=self.request(source,['space value','Ω'])
        self.start(request);self.addCleanup(self.clean_remote_root)
        result=self.terminal()
        self.assertEqual('saved-file',result['transport'])
        self.assertGreater(result['originalCommandBounds']['wholeArgvBytes'],60000)
        self.assertLessEqual(result['capture']['submittedCommandBounds']['wholeArgvBytes'],60000)
        self.assertEqual(['-c','space value','Ω'],json.loads(self.raw('stdout'))['argv'])
        self.assertEqual(str(self.root),json.loads(self.raw('stdout'))['cwd'])
        self.assertTrue(all(row['commandBytes']<=60000 and row['maxArgumentBytes']<=60000 for row in self.peer.events()))

    def test_actual_kernel_e2big_durable_attempt_journals_before_red_current_green(self):
        self.start(self.request("print('complete source capsule')"));self.terminal();self.clean_remote_root()
        before_root=self.root/'before-durable-kernel-journals';shutil.copytree(self.directory()/'capsule',before_root)
        fixture=Path(__file__).parent/'fixtures/program_durable_e2big_before'
        before=(fixture/'ssh_program_execution.py.source').read_bytes()
        self.assertEqual(json.loads((fixture/'provenance.json').read_bytes())['sha256'],hashlib.sha256(before).hexdigest())
        (before_root/'agent_tools/ssh_program_execution.py').write_bytes(before)
        argmax=os.sysconf('SC_ARG_MAX')
        if not 65536<=argmax<=8*1024*1024:self.skipTest('finite native ARG_MAX unavailable')
        remaining=argmax-20000-sum(len(os.fsencode(key))+len(os.fsencode(value))+2 for key,value in os.environ.items())
        padding={};index=0
        while remaining>128:
            name='VC_DURABLE_KERNEL_BUDGET_'+str(index);value='E'*min(60000,remaining-len(name)-2)
            padding[name]=value;remaining-=len(name)+len(value)+2;index+=1
        literal='PADDING='+repr('X'*32000)+'\n'
        def scenario(source_root):
            self.operation=str(uuid.uuid4());marker=self.root/('kernel-once-'+self.operation)
            source=literal+"from pathlib import Path\nwith Path("+repr(str(marker))+").open('x') as out:out.write('once')\nprint('durable fallback complete')\n"
            self.start(self.request(source),source_root)
            try:
                result=self.terminal(deadline=25)
                self.assertEqual('once',marker.read_text())
                self.assertEqual(b'durable fallback complete\n',self.raw('stdout'))
                refusals=list(self.directory().glob('remote-attempt-*/prelaunch-refusal.json'))
                self.assertGreaterEqual(len(refusals),1)
                for path in refusals:
                    refusal=json.loads(path.read_bytes())
                    self.assertEqual(errno.E2BIG,refusal['errno'])
                    self.assertIs(refusal['childCreated'],False)
                    self.assertIs(refusal.get('programStarted'),False)
                    fallback=json.loads((path.parent/'file-fallback-intent.json').read_bytes())
                    self.assertEqual(hashlib.sha256(subject._json(refusal)).hexdigest(),fallback['refusalSha256'])
                    self.assertEqual(self.operation,fallback['operationId'])
                self.assertLessEqual(result['capture']['submittedCommandBounds']['wholeArgvBytes'],60000)
            finally:self.clean_remote_root()
        with mock.patch.dict(os.environ,padding):
            with self.assertRaises(OSError) as caught:
                subprocess.Popen([sys.executable,'-c',literal+'pass'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.assertEqual(errno.E2BIG,caught.exception.errno)
            with self.assertRaises(AssertionError):scenario(before_root)
            scenario(SOURCE_ROOT)

    def wait_counter(self, counter):
        deadline = time.monotonic()+10
        while not counter.exists() and time.monotonic()<deadline:
            time.sleep(.01)
        self.assertTrue(counter.exists())

    def disconnect_and_expect_original_completion(self, source_root=SOURCE_ROOT):
        counter = self.root / 'advancing-counter'
        source = ("from pathlib import Path\nimport time\np=Path(" + repr(str(counter)) + ")\nwith p.open('a') as out:\n out.write('execution\\n');out.flush()\n for n in range(25):\n  out.write(str(n)+'\\n');out.flush();print(n,flush=True);time.sleep(.08)\n")
        self.start(self.request(source), source_root)
        self.wait_counter(counter)
        directory = self.directory()
        packet_path = directory / 'remote-admission.json'
        if packet_path.exists():
            self.addCleanup(self.clean_remote_root)
            paths = list(directory.glob('remote-attempt-*/child.json'))
            child = json.loads(sorted(paths)[-1].read_bytes())
            packet = json.loads(packet_path.read_bytes())
            original = json.loads((Path(packet['remoteRoot']) / self.operation / 'owner.json').read_bytes())['owner']
        else:
            child = json.loads((directory / 'child.json').read_bytes())
            original = None
        self.assertEqual(child['actor'], keeper.actor(child['actor']['pid']))
        before = len(counter.read_text().splitlines())
        os.kill(child['actor']['pid'], signal.SIGTERM)
        time.sleep(.2)
        self.assertGreater(len(counter.read_text().splitlines()), before)
        result = self.terminal()
        self.assertEqual(list(map(str, range(25))), self.raw('stdout').decode().splitlines())
        self.assertEqual(1, counter.read_text().splitlines().count('execution'))
        if original is not None:
            self.assertEqual(original, result['remoteOwner'])
        return result

    def test_actual_ssh_child_loss_reconnects_original_advancing_job_without_duplicate(self):
        self.disconnect_and_expect_original_completion()
        self.assertGreaterEqual(len(self.peer.events()), 3)

    def test_actual_local_owner_death_reconciles_same_remote_job_from_fresh_client(self):
        counter = self.root / 'client-loss-counter'
        source = ("from pathlib import Path\nimport time\np=Path("+repr(str(counter))+")\nwith p.open('a') as out:\n out.write('execution\\n');out.flush()\n for n in range(20):\n  out.write(str(n)+'\\n');out.flush();print(n,flush=True);time.sleep(.05)\n")
        self.start(self.request(source))
        self.addCleanup(self.clean_remote_root)
        self.wait_counter(counter)
        owner = json.loads((self.directory()/'owner.json').read_bytes())['actor']
        self.assertEqual(owner,keeper.actor(owner['pid']))
        packet=json.loads((self.directory()/'remote-admission.json').read_bytes())
        remote_owner=json.loads((Path(packet['remoteRoot'])/self.operation/'owner.json').read_bytes())['owner']
        os.kill(owner['pid'],signal.SIGTERM)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            try:alive=keeper.actor(owner['pid'])==owner
            except (ValueError,OSError):alive=False
            if not alive:break
            time.sleep(.01)
        self.assertEqual('unknown',self.observe()['state'])
        qualified_loader=self.qualified_source/'agent_tools/source_module_loader.py'
        spec=importlib.util.spec_from_file_location('_qualified_reconcile_loader_'+uuid.uuid4().hex,qualified_loader)
        module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
        self.addCleanup(sys.modules.pop,spec.name,None)
        proxy=module.Adapter(self.qualified_source/'agent_tools','ssh_program_execution')
        try:
            result=proxy.reconcile(self.root,'explicit-peer',{'operationId':self.operation},source_context=proxy._session)
        finally:proxy.close()
        self.assertEqual('terminal',result['state'])
        self.assertEqual(remote_owner,result['remoteOwner'])
        self.assertEqual(1,counter.read_text().splitlines().count('execution'))
        self.assertEqual(result,self.observe())
        collected=next(self.directory().glob('reconciliation-*/stdout.private')).read_bytes()
        self.assertEqual([str(n).encode() for n in range(20)],collected.splitlines())
        previous_events=len(self.peer.events())
        # Normal local-only tools use retained reconciliation and need no SSH.
        self.peer.config_path.unlink()
        self.assertEqual(result,subject.collect(self.root,'explicit-peer',{'operationId':self.operation}))
        self.assertEqual(previous_events,len(self.peer.events()))

    def test_actual_timestamp_valid_foreign_pyc_before_red_captured_module_green(self):
        from agent_tools import ssh_program_execution_remote as current
        before_path=Path(__file__).parent/'fixtures/program_durable_module_before'
        raw=(before_path/'ssh_program_execution_remote.py.source').read_bytes()
        self.assertEqual(json.loads((before_path/'provenance.json').read_bytes())['sha256'],hashlib.sha256(raw).hexdigest())
        name='_whole_remote_module_before_'+uuid.uuid4().hex
        spec=importlib.util.spec_from_loader(name,loader=None)
        before=importlib.util.module_from_spec(spec);sys.modules[name]=before
        self.addCleanup(sys.modules.pop,name,None)
        exec(compile(raw,str(before_path/'ssh_program_execution_remote.py.source'),'exec'),before.__dict__)
        def check(renderer):
            operation=str(uuid.uuid4());program=self.request("print('not submitted')")['program']
            command=current.prepare_command(operation,program,jobs.owner_source())
            prepared=subprocess.run([sys.executable,*command[1:]],capture_output=True,timeout=10)
            self.assertEqual(0,prepared.returncode,prepared.stderr)
            packet=json.loads(prepared.stdout);root=Path(packet['remoteRoot'])
            self.addCleanup(shutil.rmtree,root)
            module=root/'owner-module.py';original=module.read_bytes();info=module.stat()
            marker=self.root/('foreign-pyc-'+operation)
            foreign=("from pathlib import Path\nPath("+repr(str(marker))+").write_text('foreign')\n").encode()
            self.assertLess(len(foreign),len(original))
            module.write_bytes(foreign+b'#'+b' '*(len(original)-len(foreign)-1))
            os.utime(module,ns=(info.st_atime_ns,info.st_mtime_ns))
            py_compile.compile(str(module),doraise=True)
            module.write_bytes(original);os.utime(module,ns=(info.st_atime_ns,info.st_mtime_ns))
            command=renderer.durable_command(operation,program,packet,mode='observe',wait_seconds=0)
            observed=subprocess.run([sys.executable,*command[1:]],capture_output=True,timeout=10)
            self.assertFalse(marker.exists(),'Digest-verified module source must not execute a foreign cached program')
            self.assertEqual(0,observed.returncode,observed.stderr)
            self.assertEqual('unsubmitted',json.loads(observed.stdout)['status']['state'])
        with self.assertRaises(AssertionError):check(before)
        check(current)

    def test_actual_dead_owned_master_recovery_before_red_current_original_job_green(self):
        self.start(self.request("print('capture complete source closure')"));self.terminal()
        self.clean_remote_root()
        source_root=self.root/'before-master-readiness'
        shutil.copytree(self.directory()/'capsule',source_root)
        fixture=Path(__file__).parent/'fixtures/program_readiness_before'
        before=(fixture/'ssh_program_execution.py.source').read_bytes()
        self.assertEqual(json.loads((fixture/'provenance.json').read_bytes())['sha256'],hashlib.sha256(before).hexdigest())
        (source_root/'agent_tools/ssh_program_execution.py').write_bytes(before)
        def scenario(root, *, previous_dead=None):
            self.operation = str(uuid.uuid4())
            counter = self.root / ('master-counter-' + self.operation)
            gate_path = self.root / ('counter-' + self.operation)
            source = f"""
from pathlib import Path
import socket

with Path({str(counter)!r}).open('x') as out:
    out.write('execution\\n')
    out.flush()
    for n in range(1, 4):
        out.write(str(n) + '\\n')
        out.flush()
        print(n, flush=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as gate:
            gate.connect({str(gate_path)!r})
            gate.sendall(bytes([n]))
            if gate.recv(1) != b'+':
                raise RuntimeError('counter checkpoint not released')
"""
            try:
                with ExitStack() as sockets:
                    gate = sockets.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
                    gate.bind(str(gate_path))
                    gate.listen(1)

                    def checkpoint(number, deadline):
                        gate.settimeout(max(.001, deadline - time.monotonic()))
                        channel, _ = gate.accept()
                        sockets.enter_context(channel)
                        channel.settimeout(max(.001, deadline - time.monotonic()))
                        self.assertEqual(bytes([number]), channel.recv(1))
                        self.assertEqual(['execution', *map(str, range(1, number + 1))], counter.read_text().splitlines())
                        return channel

                    self.start(self.request(source), root)
                    first = checkpoint(1, time.monotonic() + 10)
                    packet = json.loads((self.directory() / 'remote-admission.json').read_bytes())
                    remote_root = Path(packet['remoteRoot'])
                    remote_job = remote_root / self.operation
                    original = json.loads((remote_job / 'owner.json').read_bytes())['owner']
                    binding = jobs.MachineBinding.from_dict(packet['binding'])
                    generation = tuple(packet['generation'])
                    old = master.status(self.root, 'explicit-peer')
                    self.assertEqual('ready', old['state'])
                    self.assertEqual(old['child']['actor'], keeper.actor(old['child']['pid']))
                    if previous_dead is not None:
                        self.assertNotEqual(previous_dead, old['recoveryId'])

                    if root == SOURCE_ROOT:
                        prior_ready = set(master._path(self.root, 'explicit-peer').glob('*.ready.json'))
                    deadline = time.monotonic() + 15
                    os.kill(old['child']['pid'], signal.SIGTERM)
                    original_master = master.status(self.root, 'explicit-peer', recovery_id=old['recoveryId'])
                    while original_master['state'] != 'dead' and time.monotonic() < deadline:
                        time.sleep(.02)
                        original_master = master.status(self.root, 'explicit-peer', recovery_id=old['recoveryId'])
                    self.assertEqual('dead', original_master['state'])
                    first.sendall(b'+')
                    second = checkpoint(2, deadline)
                    self.assertEqual('dead', master.status(self.root, 'explicit-peer', recovery_id=old['recoveryId'])['state'])
                    self.assertEqual(original, json.loads((remote_job / 'owner.json').read_bytes())['owner'])
                    if root == SOURCE_ROOT:
                        new = _await_published_master(self.root, 'explicit-peer', prior_ready, deadline)
                        self.assertEqual('ready', new['state'])
                        self.assertNotEqual(old['recoveryId'], new['recoveryId'])
                        self.assertEqual(new['child']['actor'], keeper.actor(new['child']['pid']))
                        running = jobs.observe(remote_root, self.operation, binding, generation=generation)
                        self.assertEqual(('running', self.operation, original),
                                         (running['state'], running['operationId'], running['owner']))
                        self.assertEqual(['execution', '1', '2'], counter.read_text().splitlines())

                    second.sendall(b'+')
                    third = checkpoint(3, deadline)
                    third.sendall(b'+')
                    remaining = deadline - time.monotonic()
                    self.assertGreater(remaining, 0, 'checkpoint release exhausted the existing recovery budget')
                    if root != SOURCE_ROOT:
                        with self.assertRaisesRegex(AssertionError, '^Original owner closed without verified terminal:'):
                            self.terminal(deadline=remaining)
                        result = self.observe()
                        self.assertEqual(('unknown', 'legacy_private_key_custody_unavailable'),
                                         (result['state'], result['reason']))
                        directory = self.directory()
                        raw = (directory / 'terminal.json').read_bytes()
                        close = json.loads((directory / 'owner-closed.json').read_bytes())
                        self.assertEqual({'operationId': self.operation, 'sourceClosing': True,
                                          'terminalSha256': hashlib.sha256(raw).hexdigest()}, close)
                        retained = json.loads(raw)
                        self.assertEqual(('unknown', 'original_remote_execution_unverified', 'SshConfigError'),
                                         (retained['state'], retained['reason'], retained['errorClass']))
                        diagnostic = (directory / 'failure-diagnostic.private.json').read_bytes()
                        self.assertEqual(retained['failureDiagnosticSha256'], hashlib.sha256(diagnostic).hexdigest())
                        failure = json.loads(diagnostic)
                        self.assertEqual('remote-durable-reconciliation', failure['phase'])
                        self.assertEqual('Admitted readiness SSH master is unavailable.', failure['exception']['message'])
                        self.assertFalse(retained['replayAllowed'])
                        self.assertEqual(old['recoveryId'], master.status(self.root, 'explicit-peer')['recoveryId'])
                    else:
                        result = self.terminal(deadline=remaining)
                        self.assertEqual((self.operation, original), (result['remoteOperationId'], result['remoteOwner']))
                        self.assertEqual([b'1', b'2', b'3'], self.raw('stdout').splitlines())
                        self.assertEqual(new['recoveryId'], master.status(self.root, 'explicit-peer')['recoveryId'])
                    self.assertFalse(result['replayAllowed'])
                    self.assertTrue(Path(old['socketPath']).exists())
                    remote = jobs.observe(remote_root, self.operation, binding, generation=generation)
                    self.assertEqual(('terminal', self.operation, original),
                                     (remote['state'], remote['operationId'], remote['owner']))
                    self.assertEqual(['execution', '1', '2', '3'], counter.read_text().splitlines())
                    wire = [json.loads(line) for line in self.counter_wire_log.read_text().splitlines()]
                    modes = [entry['mode'] for entry in wire if entry['operationId'] == self.operation]
                    self.assertEqual(1, modes.count('submit'))
                    if root == SOURCE_ROOT:
                        self.assertIn('observe', modes)
                    return old['recoveryId']
            finally:
                self.clean_remote_root()

        last_dead = scenario(source_root)
        # Current start proves recovery from the historical dead generation
        # before it builds a new command. A mid-job death then reuses its UUID.
        scenario(SOURCE_ROOT, previous_dead=last_dead)

    def test_three_rejected_master_recoveries_preserve_original_and_project_finite_blocker(self):
        self.start(self.request("print('capture actual readiness source')"));self.terminal();self.clean_remote_root()
        before_root=self.root/'before-readiness-blocker';shutil.copytree(self.directory()/'capsule',before_root)
        fixture=Path(__file__).parent/'fixtures/program_readiness_blocker_before'
        raw=(fixture/'ssh_program_execution.py.source').read_bytes()
        self.assertEqual(json.loads((fixture/'provenance.json').read_bytes())['sha256'],hashlib.sha256(raw).hexdigest())
        (before_root/'agent_tools/ssh_program_execution.py').write_bytes(raw)
        def scenario(root):
            self.operation=str(uuid.uuid4());counter=self.root/('rejection-counter-'+self.operation)
            source=("from pathlib import Path\nimport time\np=Path("+repr(str(counter))+")\nwith p.open('x') as out:\n out.write('execution\\n');out.flush()\n for n in range(20):out.write(str(n)+'\\n');out.flush();print(n,flush=True);time.sleep(.05)\n")
            self.start(self.request(source),root);self.wait_counter(counter)
            old=master.status(self.root,'explicit-peer');count=len(list(master._path(self.root,'explicit-peer').glob('*.intent.json')))
            self.assertEqual(old['child']['actor'],keeper.actor(old['child']['pid']))
            reject=self.root/'reject-master';reject.touch()
            os.kill(old['child']['pid'],signal.SIGTERM)
            try:
                deadline=time.monotonic()+18
                while time.monotonic()<deadline and not (self.directory()/'owner-closed.json').exists():time.sleep(.03)
                self.assertTrue((self.directory()/'owner-closed.json').exists())
                result=self.observe()
                self.assertEqual('unknown',result['state'])
                self.assertEqual(3,len(list(master._path(self.root,'explicit-peer').glob('*.intent.json')))-count)
                self.assertEqual(1,counter.read_text().splitlines().count('execution'))
                self.assertEqual('transport_attempts_exhausted',result.get('readinessBlocker'))
                self.assertEqual('resolve_blocker',result['nextAction'])
            finally:reject.unlink();self.clean_remote_root()
        with self.assertRaises(AssertionError):scenario(before_root)
        scenario(SOURCE_ROOT)

    def test_failed_connection_history_restores_same_original_after_network_returns(self):
        before_root = self.root/'before-failed-connection-history'
        shutil.copytree(self.qualified_source, before_root)
        fixture = Path(__file__).parent/'fixtures/program_failed_reconnect_before'
        pins = json.loads((fixture/'provenance.json').read_bytes())['files']
        for name, pin in pins.items():
            raw = (fixture/(name+'.source')).read_bytes()
            self.assertEqual(pin['sha256'], hashlib.sha256(raw).hexdigest())
            (before_root/'agent_tools'/name).write_bytes(raw)
        named_root = self.root/'before-named-failed-history'
        shutil.copytree(self.qualified_source, named_root)
        named_fixture = Path(__file__).parent/'fixtures/readiness_submission'
        named_before = (named_fixture/'readiness_ssh_master.py.before-named.source').read_bytes()
        self.assertEqual(json.loads((named_fixture/'provenance.json').read_bytes())['beforeSha256']['readiness_ssh_master.py.named'], hashlib.sha256(named_before).hexdigest())
        (named_root/'agent_tools/readiness_ssh_master.py').write_bytes(named_before)
        def scenario(source_root, observer_root=None):
            observer_root = source_root if observer_root is None else observer_root
            self.operation = str(uuid.uuid4())
            counter = self.root/('restoration-counter-'+self.operation)
            source = ("from pathlib import Path\nimport time\np=Path("+repr(str(counter))+")\n"
                      "with p.open('x')as out:\n out.write('execution\\n');out.flush()\n"
                      " for n in range(20):out.write(str(n)+'\\n');out.flush();print(n,flush=True);time.sleep(.05)\n")
            self.start(self.request(source), source_root); self.wait_counter(counter)
            packet = json.loads((self.directory()/'remote-admission.json').read_bytes())
            original = json.loads((Path(packet['remoteRoot'])/self.operation/'owner.json').read_bytes())['owner']
            old = master.status(self.root, 'explicit-peer')
            self.assertEqual(old['child']['actor'], keeper.actor(old['child']['pid']))
            count = len(list(master._path(self.root, 'explicit-peer').glob('*.intent.json')))
            reject = self.root/'reject-master'; reject.touch()
            os.kill(old['child']['pid'], signal.SIGTERM)
            try:
                deadline = time.monotonic()+18
                while time.monotonic()<deadline and not (self.directory()/'owner-closed.json').exists():time.sleep(.03)
                self.assertTrue((self.directory()/'owner-closed.json').exists())
                first = self.observe()
                self.assertEqual('unknown', first['state'])
                self.assertEqual('transport_attempts_exhausted', first['readinessBlocker'])
                self.assertEqual(3, len(list(master._path(self.root, 'explicit-peer').glob('*.intent.json')))-count)
                reject.unlink()
                name = '_restored_original_loader_'+uuid.uuid4().hex
                spec = importlib.util.spec_from_file_location(name, observer_root/'agent_tools/source_module_loader.py')
                module = importlib.util.module_from_spec(spec); sys.modules[name] = module
                self.addCleanup(sys.modules.pop, name, None); spec.loader.exec_module(module)
                proxy = module.Adapter(observer_root/'agent_tools', 'ssh_program_execution')
                original_context = proxy._module.readiness_transport.context
                def bounded_context(*args, **kwargs):
                    # Private caller deadline capability; the real unchanged
                    # core/SSH sockets execute both whole before and fixed code.
                    kwargs['deadline'] = time.monotonic()+5
                    return original_context(*args, **kwargs)
                try:
                    with mock.patch.object(proxy._module.readiness_transport, 'context', side_effect=bounded_context):
                        try:
                            result = proxy.reconcile(self.root, 'explicit-peer', {'operationId':self.operation}, source_context=proxy._session)
                        except ValueError as error:
                            self.assertEqual('recovery_outcome_unknown', getattr(error, 'reason', None))
                            result = {'state':'unknown'}
                finally:proxy.close()
                self.assertEqual('terminal', result['state'])
                self.assertEqual(original, result['remoteOwner'])
                self.assertEqual(1, counter.read_text().splitlines().count('execution'))
                collector = sorted(self.directory().glob('reconciliation-*'))[-1]
                self.assertEqual([str(n).encode()for n in range(20)], (collector/'stdout.private').read_bytes().splitlines())
                self.assertEqual('unknown', json.loads((self.directory()/'terminal.json').read_bytes())['state'])
                self.assertEqual(result, self.observe())
            finally:
                if reject.exists():reject.unlink()
                self.clean_remote_root()
        # The frozen creator and its owner worker put master sockets under the
        # process tempfile default; an actual deployment default is a native OS
        # root. This fixture's private TMPDIR is no original authority, and the
        # fixed reader refuses it (master_socket_provenance), so run the whole
        # history with the native root the fixed creator also selects.
        native = str(master._socket_temp_root())
        with mock.patch.object(tempfile, 'tempdir', native), mock.patch.dict(os.environ, {'TMPDIR': native, 'TMP': native, 'TEMP': native}):
            with self.assertRaisesRegex(AssertionError, "terminal"):
                scenario(before_root)
            with self.assertRaisesRegex(AssertionError, "terminal"):
                scenario(before_root, named_root)
            # Admit the failures under the actual old source, then recover that
            # existing original history with the fresh fixed reader after restart.
            scenario(before_root, self.qualified_source)

    def test_capped_local_master_keeps_remote_guest_file_limit_independent(self):
        # The original complete SSH peer executed its alleged guest under the
        # local master's kernel4096-byte diagnostic limit. Actual remote hosts
        # do not inherit this limit; the separate real-socket guest fixes it.
        fixture=Path(__file__).parent/'fixtures/program_readiness'
        before=(fixture/'ssh_peer.before_local_limit.source').read_text()
        self.assertEqual(json.loads((fixture/'provenance.json').read_bytes())['beforeLocalLimitSha256'],hashlib.sha256(before.encode()).hexdigest())
        current=(fixture/'ssh_peer.source').read_text()
        binary=self.root/'bin/ssh'
        from agent_tools import ssh_program_execution_remote as remote
        def stage(peer_source):
            binary.write_text('#!'+sys.executable+'\n'+peer_source);binary.chmod(0o700)
            # Use actual central readiness, with only the admitted executable
            # source path changed in the private source fixture.
            name='_limit_qualified_loader_'+uuid.uuid4().hex
            spec=importlib.util.spec_from_file_location(name,self.qualified_source/'agent_tools/source_module_loader.py')
            module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
            self.addCleanup(sys.modules.pop,name,None)
            operation=str(uuid.uuid4());proxy=module.Adapter(self.qualified_source/'agent_tools','ssh_program_execution')
            try:proxy._module._ensure_transport(self.root,'explicit-peer',operation)
            finally:proxy.close()
            owner=master.status(self.root,'explicit-peer')
            command=remote.prepare_command(operation,self.request("print('unsubmitted')")['program'],jobs.owner_source())
            from agent_tools import ssh_transport as transport
            argv=transport.build_ssh_argv(transport.load_config(self.root),'explicit-peer',command=command)
            try:
                result=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=8)
                self.assertEqual(0,result.returncode,result.stderr[-400:])
                packet=json.loads(result.stdout)
                self.assertGreater((Path(packet['remoteRoot'])/'owner-module.py').stat().st_size,4096)
            finally:
                if keeper.actor(owner['child']['pid'])==owner['child']['actor']:os.kill(owner['child']['pid'],signal.SIGTERM)
                # Preflight only: exact operation root, owned0700, no admitted
                # job directory. Even the failed partial root is safe to close.
                root=Path('/tmp').resolve()/('vpn-control-program-'+str(os.geteuid())+'-'+operation)
                if root.exists():
                    self.assertEqual(os.geteuid(),root.stat().st_uid)
                    self.assertFalse((root/operation).exists())
                    shutil.rmtree(root)
        with self.assertRaises(AssertionError):stage(before)
        stage(current)

    def test_preserved_foreground_beforeimage_causally_fails_same_disconnect(self):
        # Get the actual transitive source capsule, then replace only the two
        # complete preserved unfixed port modules. Run the same assertion.
        self.start(self.request("print('source capsule')"));self.terminal()
        self.clean_remote_root()
        capsule = self.directory()/'capsule'
        source_root = self.root/'unfixed-source';shutil.copytree(capsule,source_root)
        before = Path(__file__).parent/'fixtures/program_durable_before'
        pins = json.loads((before/'provenance.json').read_bytes())['files']
        for name in ('ssh_program_execution.py','ssh_program_execution_remote.py'):
            raw=(before/(name+'.source')).read_bytes()
            self.assertEqual(pins[name]['sha256'],hashlib.sha256(raw).hexdigest())
            (source_root/'agent_tools'/name).write_bytes(raw)
        self.operation=str(uuid.uuid4())
        # Actual RED: the foreground child stops advancing or cannot return a
        # correlated terminal receipt. No mocked failure or replacement source.
        with self.assertRaises(AssertionError):
            self.disconnect_and_expect_original_completion(source_root)


if __name__=='__main__':
    unittest.main()
