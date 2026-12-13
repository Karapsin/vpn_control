"""Real inert tmux servers/workers and original operator-owned local clients."""
import ast
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
import types
import unittest
from unittest import mock
from uuid import uuid4

from agent_tools import ssh_tmux_disconnect_probe as probe
from agent_tools import ssh_gateway_tmux_master as pins
from agent_tools.tests import test_ssh_gateway_tmux_master as fixtures
from agent_tools.tests import red_gate


QUERY_FIXTURE = Path(__file__).parent / 'fixtures/tmux_query_lifetime'


def query_lifetime_before():
    """Exact recovered HEAD bytes, not a reconstructed native failure source."""
    leaf = 'ssh_tmux_disconnect_probe.py.before.source'
    proof = json.loads((QUERY_FIXTURE / 'provenance.json').read_bytes())['files'][leaf]
    raw = (QUERY_FIXTURE / leaf).read_bytes()
    if len(raw) != proof['bytes'] or pins.sha(raw) != proof['sha256']:
        raise AssertionError('Changed Git beforeimage for tmux query lifetime')
    name = 'agent_tools._tmux_query_lifetime_before'
    before = types.ModuleType(name)
    before.__package__ = 'agent_tools'
    before.__file__ = str(QUERY_FIXTURE / leaf)
    return before, raw


class DisconnectProbeTests(fixtures.GatewayOwnerTests):
    def setUp(self):
        import pwd
        super().setUp()
        self.tmux.write_text(self.tmux.read_text().replace('start<12','start<35'))
        self.owner_source=self.home/'reviewed-owner.py';self.owner_source.write_bytes(self.raw);self.owner_source.chmod(0o600)
        owner_patch=mock.patch.object(pins,'__file__',str(self.owner_source));owner_patch.start();self.addCleanup(owner_patch.stop)
        hash_patch=mock.patch.object(probe,'OWNER_SHA',pins.sha(self.raw));hash_patch.start();self.addCleanup(hash_patch.stop)
        worker=probe.WORKER.replace('range(600)','range(40)')
        if self._testMethodName!='test_real_twenty_seconds_complete_after_exact_owned_client_disconnect':worker=worker.replace('time.sleep(1)','time.sleep(.01)')
        patch=mock.patch.object(probe,'WORKER',worker);patch.start();self.addCleanup(patch.stop)
        outer={'host':'gateway.invalid','port':22,'user':pwd.getpwuid(os.getuid()).pw_name,'identityFile':str(self.home/'.ssh/key'),'knownHostsFile':str(self.home/'.ssh/known')}
        target={**outer,'host':'arch.invalid','transport':'nested','gateway':'gateway','remoteHostAlias':'arch','remoteControlPath':'/inert/existing-master'}
        self.config=self.home/probe.transport.CONFIG_FILENAME;self.config.write_bytes(pins.canonical({'schemaVersion':1,'hosts':{'gateway':outer,'archlinux':target}}));self.config.chmod(0o600)
        self.real_popen=subprocess.Popen;self.calls=[]
        def launch(argv,**kwargs):
            if not argv or argv[0]!='/usr/bin/ssh':return self.real_popen(argv,**kwargs)
            ssh=list(argv);self.calls.append(ssh)
            self.assertEqual('/usr/bin/ssh',ssh[0]);self.assertIn('ControlPath=none',ssh);self.assertIn('ControlMaster=no',ssh)
            self.assertNotIn('inert-secret',' '.join(ssh));self.assertEqual('gateway.invalid',ssh[-2])
            command=shlex.split(ssh[-1])
            if command[0]=='/usr/bin/ssh':
                self.assertIn('ProxyCommand=false',command);self.assertIn('/inert/existing-master',command)
                command=shlex.split(command[-1])
            self.assertEqual(['/usr/bin/python3','-I','-B','-c'],command[:4])
            # A real sshd does not inherit the local SSH client's file limit.
            # This same-process inert gateway must keep its source-file writes
            # unrestricted; a separate test exercises the real local cap.
            code=command[4]
            kwargs.pop('preexec_fn',None)
            child=self.real_popen([os.sys.executable,*command[1:]],**kwargs)
            child.args=argv  # Popen retains the submitted wrapper argv after exec.
            return child
        patch=mock.patch.object(probe.subprocess,'Popen',side_effect=launch);patch.start();self.addCleanup(patch.stop)
        stage=self.home/'automatic-stage';stage.mkdir(mode=0o700)
        environment=mock.patch.dict(os.environ,{'TMPDIR':str(stage),'TMP':str(stage),'TEMP':str(stage)});environment.start();self.addCleanup(environment.stop)
        self.instances=[];self.addCleanup(self.finish_probes)
        self.query_lifetime_pairs=[]
        self.query_lifetime_children=[]

    def remember_query_resources(self, registered):
        def remember(_owner, pair):
            registered.append(pair)
            self.query_lifetime_pairs.append(pair)
            # Run only after the oracle, including an expected RED. This is
            # test cleanup, never evidence that the old producer disposed it.
            for snapshot in pair:
                self.addCleanup(snapshot.close)
        return remember

    def make(self,hop='gateway'):
        value=probe.Probe(self.home,hop,str(uuid4()));self.instances.append(value);return value

    def finish_probes(self):
        for value in self.instances:
            if value.client is not None and value.client.poll() is None and value.birth is not None:value.disconnect()
            if value.client is not None and value.client.stdin is not None:
                try:value.client.stdin.close()
                except OSError:pass
                try:value.client.wait(timeout=3)
                except subprocess.TimeoutExpired:pass
            value.close()
        deadline=time.monotonic()+4
        while time.monotonic()<deadline and list((self.home/'.vtd').glob('*/t')):time.sleep(.02)

    def wait_complete(self,value,timeout=4):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            result=value.observe()
            if result['state']=='completed':return result
            time.sleep(.03)
        self.fail(str(result))

    def test_actual_generated_loader_allows_its_own_atime_change(self):
        tree=ast.parse(probe.REMOTE)
        loader=next(ast.literal_eval(node.value) for node in ast.walk(tree)
                    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='loader' for t in node.targets))
        body=b"print('harmless-loader-completed')\n"
        worker=self.home/'harmless-worker.py';worker.write_bytes(body);worker.chmod(0o600)
        os.utime(worker,ns=(1,worker.stat().st_mtime_ns))
        before=worker.stat()  # No read occurs before the extracted loader.
        result=subprocess.run([os.sys.executable,'-I','-B','-c',loader,str(worker),pins.sha(body),str(self.home),'0'*64],capture_output=True,timeout=3)
        after=worker.stat()
        self.assertNotEqual(before.st_atime_ns,after.st_atime_ns)
        self.assertEqual(0,result.returncode,result.stderr.decode())
        self.assertEqual(b'harmless-loader-completed\n',result.stdout)
        self.assertEqual(pins.generation(before),pins.generation(after))

    def test_real_twenty_seconds_complete_after_exact_owned_client_disconnect(self):
        value=self.make();self.assertEqual('prepared',value.prepare()['state']);self.assertEqual('released',value.release()['state'])
        before=time.monotonic();self.assertEqual('disconnected',value.disconnect()['state'])
        result=self.wait_complete(value,24)
        self.assertEqual(20,result['sequence']);self.assertGreaterEqual(time.monotonic()-before,18)
        self.assertFalse(result['productAcceptance']);self.assertFalse(result['replayAllowed'])
        remote=self.home/'.vtd'/value.correlation.replace('-','')[:16]
        self.assertEqual(20,len(list(remote.glob('beat-*.json'))));self.assertTrue((remote/'terminal.json').exists())

    def test_two_fixed_hops_and_no_existing_master_control(self):
        value=self.make('archlinux');self.assertEqual('prepared',value.prepare()['state']);self.assertEqual('released',value.release()['state'])
        self.assertEqual('disconnected',value.disconnect()['state']);self.assertEqual('completed',self.wait_complete(value)['state'])
        self.assertTrue(self.calls)
        for argv in self.calls:self.assertNotIn('-O exit',' '.join(argv));self.assertNotIn('kill-server',' '.join(argv))

    def test_lost_prepare_reply_is_consumed_and_never_replayed(self):
        value=self.make();actual=value._query
        def lost(action,*args,**kwargs):actual(action,*args,**kwargs);raise ValueError('lost')
        with mock.patch.object(value,'_query',side_effect=lost):self.assertEqual('unknown',value.prepare()['state'])
        before=len(self.calls);self.assertEqual('unknown',value.prepare()['state']);self.assertEqual(before,len(self.calls))
        self.assertEqual('unknown',value.observe()['state'])

    def test_lost_release_reply_observes_completion_without_release_replay(self):
        value=self.make();self.assertEqual('prepared',value.prepare()['state']);actual=value._query
        def lost(action,*args,**kwargs):actual(action,*args,**kwargs);raise ValueError('lost')
        with mock.patch.object(value,'_query',side_effect=lost):self.assertEqual('unknown',value.release()['state'])
        before=len(self.calls);self.assertEqual('unknown',value.release()['state']);self.assertEqual(before,len(self.calls))
        self.assertEqual('disconnected',value.disconnect()['state']);self.assertEqual('completed',self.wait_complete(value)['state'])

    def test_client_birth_mismatch_never_signals_any_process(self):
        value=self.make();self.assertEqual('prepared',value.prepare()['state']);actual=probe._birth
        with mock.patch.object(probe,'_birth',return_value={**value.birth,'birthSha':'f'*64}),mock.patch.object(os,'kill',side_effect=AssertionError('no signal')):
            self.assertEqual('unknown',value.disconnect()['state'])
        # The durable disconnect fence remains consumed even with identity restored.
        with mock.patch.object(os,'kill',side_effect=AssertionError('no replay')):self.assertEqual('unknown',value.disconnect()['state'])
        self.assertEqual(actual(value.client),value.birth)

    def test_same_byte_config_drift_rejects_release_before_query(self):
        value=self.make();self.assertEqual('prepared',value.prepare()['state']);self.config.write_bytes(self.config.read_bytes());before=len(self.calls)
        self.assertEqual('unknown',value.release()['state']);self.assertEqual(before,len(self.calls))

    def test_raw_reply_is_durable_before_schema_rejection(self):
        value=self.make();actual=value._query
        def malformed(action,*args,**kwargs):
            result=actual(action,*args,**kwargs);result['anchor']['pane']['startTicks']=True;return result
        with mock.patch.object(value,'_query',side_effect=malformed):self.assertEqual('unknown',value.prepare()['state'])
        capsules=list(value.job.glob('query-*'));self.assertEqual(1,len(capsules))
        self.assertTrue((capsules[0]/'receipt.json').exists());self.assertGreater((capsules[0]/'stdout.private').stat().st_size,0)

    def test_completed_query_releases_handles_and_guards_original_raw_evidence(self):
        value = self.make()
        directories = {}
        captures = {}
        children = self.query_lifetime_children
        registered = []
        open_directory = pins.Authority.directory
        open_capture = pins.Authority.capture
        automatic = probe.transport._automatic_module()

        def remember_directory(authority, path, *args, **kwargs):
            result = open_directory(authority, path, *args, **kwargs)
            if Path(path).parent == value.job:
                directories[id(result)] = result
            return result

        def remember_capture(authority, path, *args, **kwargs):
            result = open_capture(authority, path, *args, **kwargs)
            if Path(path).parent.parent == value.job:
                captures[id(result)] = result
            return result

        reply = b'{"state":"running"}\n'

        def inert_query(argv, **kwargs):
            self.assertIsInstance(argv, probe.transport.BoundInlineArgv)
            self.assertIsNotNone(argv.saved_plan)
            self.assertEqual(registered[-1], (argv.saved_plan.config_custody, argv.saved_plan.key_custody))
            for snapshot in registered[-1]:
                snapshot.check()
            kwargs.pop('preexec_fn')
            command = f'import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write({reply!r})'
            child = self.real_popen([os.sys.executable, '-I', '-B', '-c', command], **kwargs)
            child.args = argv
            children.append(child)
            return child

        with (
            mock.patch.object(pins.Authority, 'directory', new=remember_directory),
            mock.patch.object(pins.Authority, 'capture', new=remember_capture),
            mock.patch.object(automatic, '__source_plan_resources__',
                              side_effect=self.remember_query_resources(registered), create=True),
            mock.patch.object(probe.subprocess, 'Popen', side_effect=inert_query) as launch,
        ):
            self.assertEqual({'state': 'running'}, value._query('observe'))
            self.assertEqual(0, children[0].returncode)
            self.assertTrue(children[0].stdin.closed)
            self.assertTrue(directories)
            self.assertTrue(captures)
            self.assertTrue(all(not directory.chain for directory in directories.values()))
            self.assertTrue(all(captured.fd == -1 for captured in captures.values()))
            for snapshot in registered[0]:
                self.assertTrue(snapshot._closed, 'completed query retained its inline fallback')
                self.assertEqual([], snapshot._fds)
            capsule, = value.job.glob('query-*')
            raw = capsule / 'stdout.private'
            receipt = json.loads((capsule / 'receipt.json').read_bytes())
            self.assertEqual(reply, raw.read_bytes())
            self.assertEqual(b'', (capsule / 'stderr.private').read_bytes())
            self.assertEqual(pins.sha(reply), receipt['stdout']['sha256'])
            value._guard()

            raw.write_bytes(b'{"state":"prepared"}\n')
            with self.assertRaisesRegex(ValueError, 'file_changed|query_history_changed'):
                value._query('observe')
            self.assertEqual(1, launch.call_count)
            self.assertEqual(2, len(registered))
            self.assertTrue(all(snapshot._closed for snapshot in registered[1]))

    def test_prepare_inline_fallback_stays_held_until_its_owned_client_and_sinks_close(self):
        value = self.make()
        automatic = probe.transport._automatic_module()
        registered = []
        reply = b'{"state":"prepared"}\n'

        def end_local_child(child):
            if not child.stdin.closed:
                child.stdin.close()
            child.wait(timeout=3)

        def inert_prepare(argv, **kwargs):
            self.assertIsInstance(argv, probe.transport.BoundInlineArgv)
            self.assertIsNotNone(argv.saved_plan)
            self.assertEqual(registered[-1], (argv.saved_plan.config_custody, argv.saved_plan.key_custody))
            kwargs.pop('preexec_fn')
            command = (
                'import sys; sys.stdin.buffer.readline(); '
                f'sys.stdout.buffer.write({reply!r}); sys.stdout.buffer.flush(); '
                'sys.stdin.buffer.readline()'
            )
            child = self.real_popen([os.sys.executable, '-I', '-B', '-c', command], **kwargs)
            child.args = argv
            self.query_lifetime_children.append(child)
            self.addCleanup(end_local_child, child)
            return child

        def observe_inert_birth(child):
            self.assertIsNone(child.poll())
            self.assertIs(child.args, value.client_argv)
            return {'pid': child.pid, 'birthSha': '0' * 64}

        with (
            mock.patch.object(automatic, '__source_plan_resources__',
                              side_effect=self.remember_query_resources(registered), create=True),
            mock.patch.object(probe.subprocess, 'Popen', side_effect=inert_prepare) as launch,
            mock.patch.object(probe, '_birth', side_effect=observe_inert_birth),
        ):
            self.assertEqual({'state': 'prepared'}, value._query('prepare', keep=True))
            snapshots, = registered
            self.assertIsNone(value.client.poll())
            self.assertEqual(2, len(value.raw_fds))
            for snapshot in snapshots:
                snapshot.check()
                self.assertFalse(snapshot._closed)
            value.close()
            self.assertEqual([], value.raw_fds)
            self.assertIsNone(value.client.poll())
            for snapshot in snapshots:
                snapshot.check()
            value.client.stdin.write(b'end-owned-inert-fixture\n')
            value.client.stdin.flush()
            value.client.wait(timeout=3)
            self.assertEqual(0, value.client.returncode)
            self.assertFalse(value.client.stdin.closed)
            for snapshot in snapshots:
                snapshot.check()
            value.close()
            self.assertTrue(value.client.stdin.closed)
            for snapshot in snapshots:
                self.assertTrue(snapshot._closed, 'closed prepare retained its inline fallback')
                self.assertEqual([], snapshot._fds)
            self.assertEqual(1, launch.call_count)


    def test_real_output_limit_preserves_raw_and_consumes_prepare(self):
        value=self.make()
        code="import os,resource;resource.setrlimit(resource.RLIMIT_FSIZE,(4096,resource.getrlimit(resource.RLIMIT_FSIZE)[1]));os.write(1,b'x'*5000)"
        def overflow(argv,**kwargs):
            child=self.real_popen([os.sys.executable,'-I','-B','-c',code],**kwargs);child.args=argv;return child
        with mock.patch.object(probe.subprocess,'Popen',side_effect=overflow):self.assertEqual('unknown',value.prepare()['state'])
        capsule=next(value.job.glob('query-*'))
        self.assertEqual(4096,(capsule/'stdout.private').stat().st_size)
        self.assertEqual(0,(capsule/'stderr.private').stat().st_size)
        self.assertTrue((capsule/'receipt.json').exists())
        with mock.patch.object(probe.subprocess,'Popen',side_effect=AssertionError('no replay')):self.assertEqual('unknown',value.prepare()['state'])

    def test_partial_failed_reply_remains_durable_with_empty_stderr(self):
        value=self.make()
        def partial(argv,**kwargs):
            child=self.real_popen([os.sys.executable,'-I','-B','-c',"import os;os.write(1,b'{partial');raise SystemExit(7)"],**kwargs);child.args=argv;return child
        with mock.patch.object(probe.subprocess,'Popen',side_effect=partial):self.assertEqual('unknown',value.prepare()['state'])
        capsule=next(value.job.glob('query-*'))
        self.assertEqual(b'{partial',(capsule/'stdout.private').read_bytes());self.assertEqual(b'',(capsule/'stderr.private').read_bytes())
        self.assertTrue((capsule/'receipt.json').exists())


for _name in dir(DisconnectProbeTests):
    if _name.startswith('test_') and _name not in DisconnectProbeTests.__dict__:setattr(DisconnectProbeTests,_name,None)
del _name


@unittest.skipUnless(os.name == 'posix', 'POSIX fixture')
class QueryLifetimeCausalTests(unittest.TestCase):
    def test_git_beforeimage_fails_both_current_cleanup_oracles(self):
        if not red_gate.red_required(
            self, QUERY_FIXTURE / 'ssh_tmux_disconnect_probe.py.before.source',
            QUERY_FIXTURE / 'provenance.json',
        ):
            return
        before, raw = query_lifetime_before()
        names = (
            'test_completed_query_releases_handles_and_guards_original_raw_evidence',
            'test_prepare_inline_fallback_stays_held_until_its_owned_client_and_sinks_close',
        )
        cases = [DisconnectProbeTests(name) for name in names]
        result = unittest.TestResult()
        with mock.patch.dict(sys.modules, {before.__name__: before}):
            exec(compile(raw, before.__file__, 'exec'), before.__dict__)
            with mock.patch.object(sys.modules[__name__], 'probe', before):
                unittest.TestSuite(cases).run(result)
        self.assertEqual(2, result.testsRun)
        self.assertEqual([], result.errors, result.errors)
        self.assertEqual(2, len(result.failures), result.failures)
        failures = {case._testMethodName: trace for case, trace in result.failures}
        self.assertIn('AssertionError', failures[names[0]])
        self.assertIn('directory.chain', failures[names[0]])
        self.assertIn('value.client.stdin.closed', failures[names[1]])
        for case in cases:
            self.assertEqual(1, len(case.query_lifetime_children))
            for child in case.query_lifetime_children:
                self.assertEqual(0, child.returncode)
                self.assertTrue(child.stdin.closed)
            self.assertEqual(1, len(case.query_lifetime_pairs))
            for pair in case.query_lifetime_pairs:
                for snapshot in pair:
                    self.assertTrue(snapshot._closed)
                    self.assertEqual([], snapshot._fds)
