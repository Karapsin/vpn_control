"""Complete preserved callers, delayed Unix sockets and returned-body custody."""
import hashlib,json,os,shutil,subprocess,sys,tempfile,time,unittest,uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from agent_tools import source_module_loader as loader
from agent_tools.tests import test_readiness_transport as readiness_fixture
from agent_tools import ssh_channel_keeper_entry as keeper
from agent_tools.tests import red_gate

FIXTURE=Path(__file__).parent/'fixtures/ssh_absolute_deadline'
SOURCES=tuple(sorted(set(keeper.NAMES)|set((
    'ssh_automatic_program.py','ssh_privileged_program.py','private_config_custody.py',
    'readiness.py','readiness_transport.py','readiness_ssh_master.py','readiness_nested_channel.py','readiness_nested_membership.py',
    'ssh_dispatch_admission.py','ssh_direct_nested_channel.py','ssh_direct_inventory.py'))))


def deadline_transport(name):
    # The caller imports captured sources from this fixture. The importer
    # checks every ancestor, including the parent of the temporary directory.
    peer = readiness_fixture.ReadinessTransportTests(name)
    peer.temporary_parent = Path.home()
    return peer


@unittest.skipUnless(os.name=='posix','owned Unix SSH fixture')
class AbsoluteDeadlineTests(unittest.TestCase):
    def test_complete_before_missing_membership_refuses_current_caller_fixed_closure_admits(self):
        self.check_caller_membership()

    def check_caller_membership(self):
        import types
        fixture=Path(__file__).parent/'fixtures/ssh_deadline_membership_packaging'
        raw=(fixture/'test.before.source').read_bytes()
        provenance=json.loads((fixture/'provenance.json').read_bytes())
        self.assertEqual(provenance['beforeSha256'],hashlib.sha256(raw).hexdigest())
        before=types.ModuleType('agent_tools.tests._deadline_membership_before')
        before.__file__=__file__;before.__package__=__package__
        exec(compile(raw,__file__,'exec'),before.__dict__)
        before.readiness_fixture = SimpleNamespace(ReadinessTransportTests=deadline_transport)
        original=before.AbsoluteDeadlineTests('runTest')
        with self.assertRaises(FileNotFoundError) as red:
            with original.caller():pass
        self.assertEqual('readiness_nested_membership.py',Path(red.exception.filename).name)
        with self.caller():pass

    def test_copied_caller_checks_its_own_directory_during_import(self):
        from agent_tools import ssh_nested_socket_retirement as frozen

        # Model unrelated /tmp activity inside a directory this test owns.
        allocate = tempfile.TemporaryDirectory
        shared = Path('/tmp').resolve()
        busy = Path(self.enterContext(allocate())).resolve()

        def directory(*args, **kwargs):
            if kwargs.get('dir') == shared:
                kwargs['dir'] = busy
            return allocate(*args, **kwargs)

        guard = frozen.parent_guard

        def pin_during_change(source, parent):
            changed = False

            def change_parent(chain):
                nonlocal changed
                if not changed:  # After capturing the ancestors, before the first check.
                    changed = True
                    with allocate(dir=parent):
                        return guard(chain)
                return guard(chain)

            with mock.patch.object(frozen, 'parent_guard', change_parent):
                return frozen.file_pin(source, body=True)['sha256']

        adapter = loader.Adapter
        observed = []

        def check_copy(folder, entry):
            if entry != 'ssh_transport' or Path(folder).name != 'captured-tools':
                return adapter(folder, entry)
            source = folder / 'ssh_nested_socket_retirement.py'
            membership = (folder / 'readiness_nested_membership.py').is_file()
            observed.append(membership)
            with self.subTest(membership=membership):
                digest = hashlib.sha256(source.read_bytes()).hexdigest()
                self.assertEqual(digest, pin_during_change(source, busy))
                with self.assertRaisesRegex(ValueError, 'route_parent_changed'):
                    pin_during_change(source, folder)
            return adapter(folder, entry)

        with mock.patch.object(tempfile, 'TemporaryDirectory', directory), \
                mock.patch.object(loader, 'Adapter', check_copy):
            self.check_caller_membership()
        self.assertEqual([False, True], observed)

    def red_phases(self):
        # The preserved callers' RED half reruns only when its proof can change (red_gate).
        red=red_gate.red_required(self,*sorted(FIXTURE.glob('*.before.source')),FIXTURE/'provenance.json')
        return ((True,)if red else())+(False,)

    @contextmanager
    def caller(self,original=False,delay='probe'):
        f=deadline_transport('runTest');f.setUp()
        proxy=None
        try:
            tools=Path(__file__).resolve().parents[1];folder=f.root/'captured-tools';folder.mkdir(mode=0o700)
            manifest=json.loads((FIXTURE/'provenance.json').read_bytes())['beforeSha256']
            for name in SOURCES:
                before=FIXTURE/(name+'.before.source')
                raw=before.read_bytes()if original and before.exists()else(tools/name).read_bytes()
                if original and before.exists():self.assertEqual(manifest[before.name],hashlib.sha256(raw).hexdigest())
                (folder/name).write_bytes(raw)
            proxy=loader.Adapter(folder,'ssh_transport');session=proxy._session;t=proxy._module
            master=session.load('readiness_ssh_master')
            delayed=f.root/'delay';counter=f.root/'target-count'
            if delay == 'stage':
                reached = delayed.with_name('stage-reached')
                release = delayed.with_name('stage-release')
                delay_command = (
                    'len(command)>=7 and len(command[-3])==32 and '
                    'command[-2].isdigit() and len(command[-1])==64'
                )
                delay_body = (
                    f"     Path({str(reached)!r}).touch()\n"
                    "     limit=time.monotonic()+12\n"
                    f"     while not Path({str(release)!r}).exists():\n"
                    "      if time.monotonic()>=limit:raise RuntimeError('owned_stage_release_missing')\n"
                    "      time.sleep(.02)\n"
                )
            else:
                delay_command = "'SSH_CONNECTION' in request['command']"
                delay_body = "     time.sleep(.6)\n"
            source=f.binary.read_text().replace(
                'result=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True,',
                f"if Path({str(delayed)!r}).exists() and {delay_command}:\n"
                + delay_body
                + "    result=subprocess.run(command,input=base64.b64decode(request.get('stdin','')),capture_output=True,").replace(
                "client.sendall(json.dumps(request).encode()+b'\\n');reply=receive(client)",
                "if '-O' not in args:request['stdin']=base64.b64encode(sys.stdin.buffer.read()).decode()\n client.sendall(json.dumps(request).encode()+b'\\n');reply=receive(client)").replace(
                "   connection.sendall(json.dumps(reply).encode()+b'\\n')",
                "   try:connection.sendall(json.dumps(reply).encode()+b'\\n')\n   except BrokenPipeError:pass")
            source=source.replace("modefile=Path(os.environ['VC_READINESS_FIXTURE_MODE'])","modefile=Path(os.environ['VC_READINESS_FIXTURE_MODE'])\nos.environ.update(TMPDIR="+repr(str(f.peer.peer))+",TMP="+repr(str(f.peer.peer))+",TEMP="+repr(str(f.peer.peer))+")")
            f.binary.write_text(source)
            prefix=t.fresh_direct_prefix;build=t._build_ssh_argv;spawn=master.session._spawn
            def fixture_prefix(config,host):
                argv,endpoint=prefix(config,host);return [str(f.binary),*argv[1:]],endpoint
            def fixture_build(*args,**kwargs):
                value=build(*args,**kwargs);value[0]=str(f.binary);return value
            def fixture_spawn(*args,**kwargs):
                child=spawn(*args,**kwargs);f.children.append(child);return child
            with mock.patch.object(t,'fresh_direct_prefix',side_effect=fixture_prefix),mock.patch.object(t,'_build_ssh_argv',side_effect=fixture_build),mock.patch.object(master.session,'_spawn',side_effect=fixture_spawn):
                op=str(uuid.uuid4())
                with t.admitted_transport(f.root,'explicit-peer',op,deadline=time.monotonic()+30)as admission:
                    code='from pathlib import Path;import sys;p=Path('+repr(str(counter))+');p.open("a").write("once\\n");sys.stdout.buffer.write(sys.stdin.buffer.read()or b"returned")'
                    plan=t.build_saved_program_argv(t.load_config(f.root),'explicit-peer',command=('python3','-I','-B','-c',code))
                    session.hold_result(plan)
                    yield t,plan,admission,delayed,counter,f
                    session.guard()
        finally:
            if proxy is not None:proxy.close()
            f.doCleanups()

    def test_complete_before_total_timeout_red_current_never_dispatches_target_after_budget(self):
        for original in self.red_phases():
            with self.caller(original)as(t,plan,admission,delay,counter,f):
                delay.touch();started=time.monotonic()
                # The stdin-reading fixture peer gets explicit EOF, never the caller's stream.
                if original:
                    result=t.run_ssh(plan,stdin=subprocess.DEVNULL,capture_output=True,timeout=.5)
                    self.assertEqual(0,result.returncode);self.assertEqual('once\n',counter.read_text());self.assertGreater(time.monotonic()-started,.5)
                else:
                    with self.assertRaises(t.PrelaunchReadinessRefusal)as refusal:t.run_ssh(plan,stdin=subprocess.DEVNULL,capture_output=True,timeout=.5)
                    self.assertEqual('readiness_deadline',refusal.exception.reason)
                    self.assertFalse(counter.exists());self.assertIs(False,refusal.exception.executable_started)
                    self.assertLess(time.monotonic()-started,2)

    def test_stage_has_same_total_budget_and_never_starts_original_target(self):
        # Keep real readiness/custody checks separate from the controlled
        # stage latency. The stage must receive only the caller's remainder.
        total_budget = 15
        for original in self.red_phases():
            with self.caller(original, delay='stage') as (transport, plan, _, delay, counter, fixture):
                stage_reached = delay.with_name('stage-reached')
                stage_release = delay.with_name('stage-release')
                automatic = transport._automatic_module()
                actual_stage = automatic._stage
                stage_budgets = []
                budget_reads = []

                def measured_remainder(*args, **kwargs):
                    entered = time.monotonic()
                    remaining = actual_remainder(*args, **kwargs)
                    budget_reads.append((remaining, entered, time.monotonic()))
                    return remaining

                def stage_after_peer_is_ready(argv, payload, remaining):
                    stage_budgets.append(remaining)
                    if not original:
                        self.assertTrue(budget_reads, 'stage budget was not read from the active deadline')
                        passed, before, after = budget_reads[-1]
                        deadline = transport._SUBMISSION_DEADLINE.get()
                        self.assertEqual(passed, remaining)
                        self.assertLessEqual(deadline - after, remaining)
                        self.assertLessEqual(remaining, deadline - before)
                    deadline_set = False

                    def monotonic():
                        nonlocal deadline_set
                        now = time.monotonic()
                        # The first clock read sets the real stage deadline.
                        # Age it only after the physical peer receives the stage.
                        if deadline_set and stage_reached.exists():
                            if not stage_release.exists():
                                stage_release.touch()
                            return now + total_budget + 1
                        deadline_set = True
                        return now

                    with mock.patch.object(automatic, 'time', SimpleNamespace(monotonic=monotonic)):
                        return actual_stage(argv, payload, remaining)

                budget_probe = nullcontext()
                if not original:
                    actual_remainder = transport._remaining_timeout
                    budget_probe = mock.patch.object(transport, '_remaining_timeout', measured_remainder)
                delay.touch()
                with budget_probe, mock.patch.object(automatic, '_stage', stage_after_peer_is_ready):
                    kwargs = {'stdin': subprocess.DEVNULL, 'capture_output': True, 'timeout': total_budget}
                    if original:
                        self.assertEqual(0, transport.run_ssh(plan, **kwargs).returncode)
                    else:
                        with self.assertRaisesRegex(ValueError, '^automatic_stage_unknown_timeout$'):
                            transport.run_ssh(plan, **kwargs)

                self.assertTrue(stage_reached.exists(), 'owned peer never received the stage')
                self.assertTrue(stage_release.exists(), 'stage clock never aged after the peer was ready')
                self.assertEqual(1, len(stage_budgets))
                if original:
                    self.assertGreater(stage_budgets[0], total_budget)
                    self.assertEqual('once\n', counter.read_text())
                else:
                    self.assertGreater(stage_budgets[0], 0)
                    self.assertLess(stage_budgets[0], total_budget)
                    self.assertFalse(counter.exists())
                    journal = fixture.root / '.rag_index/ssh-automatic-program' / plan.correlation
                    observation = json.loads((journal / 'stage.observation.json').read_bytes())
                    self.assertGreater(observation['inputBytes'], 0)
                    self.assertEqual(observation['inputBytes'], observation['sentBytes'])
                    self.assertEqual({'state': 'unknown', 'replayAllowed': False},
                                     json.loads((journal / 'unknown.json').read_bytes()))
                    self.assertFalse((journal / 'execution-intent.json').exists())

    def test_returned_private_body_survives_only_readiness_change_without_replay(self):
        private=b'private-input-never-an-exception-or-receipt'
        for original in self.red_phases():
            with self.caller(original)as(t,plan,admission,delay,counter,f):
                def runner(argv,**kwargs):
                    result=subprocess.run(argv,**kwargs)
                    from_module=sys.modules[type(admission).__module__]
                    readiness=sys.modules[from_module.__package__+'.readiness']
                    from_module.add_dispatch_guard(admission,lambda:(_ for _ in ()).throw(readiness.ReadinessBlocked('connection_generation_changed',admission.operation_identity)))
                    return result
                if original:
                    with self.assertRaises(ValueError)as red:t.run_ssh(plan,runner=runner,input=private,capture_output=True,timeout=5)
                    self.assertFalse(hasattr(red.exception,'take_submitted_result'))
                else:
                    with self.assertRaises(t.SubmittedResultReadinessChanged)as changed:t.run_ssh(plan,runner=runner,input=private,capture_output=True,timeout=5)
                    error=changed.exception
                    self.assertNotIn(private.decode(),repr(error));self.assertNotIn(private.decode(),str(vars(error)))
                    self.assertIs(False,error.replay_allowed);self.assertIs(True,error.target_executable_started)
                    result=error.take_submitted_result();self.assertEqual(private,result.stdout)
                    with self.assertRaises(ValueError):error.take_submitted_result()
                self.assertEqual('once\n',counter.read_text())
                directory=f.root/'.rag_index/ssh-automatic-program'/plan.correlation
                self.assertTrue(all(private not in p.read_bytes()for p in directory.iterdir()))

    def test_source_custody_change_cannot_expose_original_private_body(self):
        with self.caller()as(t,plan,admission,delay,counter,f):
            def runner(argv,**kwargs):
                result=subprocess.run(argv,**kwargs)
                config=f.root/t.CONFIG_FILENAME;config.write_bytes(config.read_bytes()+b' ')
                return result
            with self.assertRaises(ValueError)as blocked:t.run_ssh(plan,runner=runner,input=b'PRIVATE',capture_output=True,timeout=5)
            self.assertNotIsInstance(blocked.exception,t.SubmittedResultReadinessChanged)
            self.assertFalse(hasattr(blocked.exception,'take_submitted_result'));self.assertTrue(counter.exists())



class QualifiedRouteTests(unittest.TestCase):
    def setUp(self):
        import socket,threading
        from agent_tools.tests import test_readiness_nested_channel as fixture
        self.f=fixture.ReadinessNestedChannelTests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups);self.f.admit()
        self.socket=socket.socket(socket.AF_UNIX);self.path=self.f.root/'qualified-route-peer';self.socket.bind(str(self.path));self.socket.listen();self.socket.settimeout(.1)
        self.stopped=threading.Event();self.requests=[]
        def serve():
            while not self.stopped.is_set():
                try:client,_=self.socket.accept()
                except socket.timeout:continue
                with client:
                    data=b''
                    while not data.endswith(b'\n'):
                        block=client.recv(4096)
                        if not block:break
                        data+=block
                    if not data:continue
                    request=json.loads(data);self.requests.append(request);time.sleep(.05)
                    client.sendall(json.dumps(self.f.fixture.result).encode())
        thread=threading.Thread(target=serve);thread.start()
        def close():self.stopped.set();thread.join(timeout=2);self.socket.close()
        self.addCleanup(close)
        self.real_popen=subprocess.Popen
        def peer(argv,**kwargs):
            import ast,shlex
            remote=shlex.split(argv[-1]);self.assertEqual('status',remote[6]);self.assertEqual(self.f.corr,remote[5])
            expression=ast.parse(remote[4],mode='eval').body
            self.assertEqual(self.f.fixture.expected_remote,ast.literal_eval(expression.args[0]))
            code='import json,socket,sys;body=json.loads(sys.stdin.buffer.read());assert body=={};s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(json.dumps({"action":"status","correlation":sys.argv[2]}).encode()+b"\\n");out=b""\nwhile True:\n b=s.recv(4096)\n if not b:break\n out+=b\nsys.stdout.buffer.write(out)'
            return self.real_popen([sys.executable,'-I','-B','-c',code,str(self.path),self.f.corr],**kwargs)
        patched=mock.patch.object(subprocess,'Popen',side_effect=peer);patched.start();self.addCleanup(patched.stop)
        from agent_tools import readiness_nested_channel as n,ssh_transport as t
        self.n=n;self.t=t;self.config=t.load_config(self.f.root)
        self.binding=n.qualified_route(self.f.root,'archlinux',self.config,deadline=time.monotonic()+5)

    def test_complete_original_builder_duplicate_probe_red_current_held_route_green(self):
        import types
        path=FIXTURE/'ssh_transport.py.before.source';raw=path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),json.loads((FIXTURE/'provenance.json').read_bytes())['beforeSha256'][path.name])
        # This pure original builder grants no submission authority. Preserve
        # its complete source, using the same trusted dependency directory.
        before=types.ModuleType('agent_tools._original_route_builder_'+uuid.uuid4().hex);before.__package__='agent_tools';before.__file__=self.t.__file__
        with mock.patch.dict(sys.modules,{before.__name__:before}):exec(compile(raw,before.__file__,'exec'),before.__dict__)
        with self.t._qualified_route_scope(self.binding):
            count=len(self.requests)
            for _ in range(3):before._build_ssh_argv(self.config,'archlinux',command=('true',))
            self.assertEqual(3,len(self.requests)-count)
            count=len(self.requests)
            for _ in range(3):self.t._build_ssh_argv(self.config,'archlinux',command=('true',))
            self.assertEqual(count,len(self.requests))
        self.assertEqual(1,sum(call[6]=='prepare'for call in self.f.fixture.calls))

    def test_changed_current_pointer_rejects_new_dispatch_but_preserves_original_history(self):
        path=self.n.directory(self.f.root,'archlinux')/'current.json'
        path.write_bytes(path.read_bytes()+b' ')
        with self.assertRaises(self.n.NestedUnknown):self.n.source_options(self.binding,self.f.root,'archlinux',self.config)
        self.assertEqual(self.f.corr,self.n.original_source_options(self.binding,self.f.root,'archlinux',self.config)['correlationId'])

    def test_changed_original_capsule_or_private_inventory_refuses_static_binding(self):
        from agent_tools import ssh_fresh_nested_channel as channel
        directory=channel._context_journal(self.f.root,'archlinux',self.f.corr,False,True)
        path=directory/(self.f.corr+'.remote.source');path.write_bytes(path.read_bytes()+b' ')
        count=len(self.requests)
        with self.assertRaises(self.n.NestedUnknown):self.n.source_options(self.binding,self.f.root,'archlinux',self.config)
        self.assertEqual(count,len(self.requests))

    def test_inventory_generation_replacement_is_not_hidden_by_equal_bytes(self):
        path=self.f.root/self.t.CONFIG_FILENAME;path.write_bytes(path.read_bytes())
        count=len(self.requests)
        with self.assertRaises(self.n.NestedUnknown):self.n.source_options(self.binding,self.f.root,'archlinux',self.config)
        self.assertEqual(count,len(self.requests))

    def test_wrong_ready_connection_foreign_target_and_concurrent_context_never_borrow(self):
        from types import SimpleNamespace
        from concurrent.futures import ThreadPoolExecutor
        from agent_tools import ssh_dispatch_admission as admitted
        owner=admitted.Admission(self.f.root,'archlinux',str(uuid.uuid4()),SimpleNamespace(_unused=True,adapter=SimpleNamespace(_qualified_route=(self.binding,'actual')),deadline=None),SimpleNamespace(connection='foreign'))
        token=admitted._ACTIVE.set((owner,))
        try:self.assertIsNone(self.t._qualified_binding(self.config,'archlinux'))
        finally:admitted._ACTIVE.reset(token)
        other=self.f.root/'foreign-root';other.mkdir()
        with self.assertRaises(self.n.NestedUnknown):self.n.source_options(self.binding,other,'archlinux',self.config)
        with self.assertRaises(self.n.NestedUnknown):self.n.source_options(self.binding,self.f.root,'foreign',self.config)
        count=len(self.requests)
        with self.t._qualified_route_scope(self.binding):
            with ThreadPoolExecutor(max_workers=1)as pool:pool.submit(self.t._build_ssh_argv,self.config,'archlinux',command=('true',)).result()
            self.t._build_ssh_argv(self.config,'archlinux',command=('true',))
        self.assertEqual(1,len(self.requests)-count)

if __name__=='__main__':unittest.main()
