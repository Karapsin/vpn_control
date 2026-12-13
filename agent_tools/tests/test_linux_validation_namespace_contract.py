"""Fast checks for Linux validation launch decisions, with no namespace or SSH effects."""

import builtins
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tempfile
from textwrap import dedent
from types import FunctionType, SimpleNamespace
import unittest
from unittest import mock

from agent_tools import readiness_ssh_master as master
from agent_tools import source_module_loader as loader
from agent_tools import readiness_windows_managed_create as managed_create
from agent_tools.tests import red_gate


REPOSITORY = Path(loader.__file__).resolve().parents[1]
FIXTURE = Path(__file__).with_name('fixtures') / 'linux_validation_namespace_contract' / 'observed-decisions.json'
FIXTURE_SHA256 = '9457b57db1bf20e1cd578a9dda5de91cc6b5e8e10ba016c4971d6d936efcec1c'
FIDELITY_FIXTURE = FIXTURE.with_name('namespace-fidelity.json')
FIDELITY_FIXTURE_SHA256 = 'a8e191e71a4a3909ba5c6d486967ffdd0c2a0dc5139583c108f38655d8cf3fc1'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def evaluate(program, **inputs):
    exec(compile(program, '<authenticated namespace decision>', 'exec'), inputs)
    return inputs


class NativePath(PurePosixPath):
    def resolve(self):
        return self


def stock_socket_root(roots):
    """Invoke the unchanged stock helper with recorded native stat inputs."""
    descriptors = {}

    def open_directory(path, flags):
        row = roots[str(path)]
        if not row['exists']:
            raise FileNotFoundError(path)
        assert flags == os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        descriptor = len(descriptors) + 3
        descriptors[descriptor] = path
        return descriptor

    def named_stat(path):
        row = roots[str(path)]
        return SimpleNamespace(st_dev=row['device'], st_ino=row['inode'],
                               st_mode=stat.S_IFDIR | int(row['mode'], 8),
                               st_uid=row['uid'], st_gid=row['gid'])

    boundaries = SimpleNamespace(O_RDONLY=os.O_RDONLY, O_DIRECTORY=os.O_DIRECTORY, O_NOFOLLOW=os.O_NOFOLLOW,
                                 open=open_directory, fstat=lambda fd: named_stat(descriptors[fd]),
                                 lstat=named_stat, close=descriptors.pop)
    original = master._socket_temp_root
    probe = FunctionType(original.__code__, {**original.__globals__, 'os': boundaries, 'Path': NativePath})
    try:
        return str(probe()), None
    except master.MasterUnknown as error:
        return None, str(error)
    finally:
        assert not descriptors, 'stock helper left a directory owner open'


@contextmanager
def _machine_id_inputs(info, contents):
    """Bind stock host_machine to inert opened-file observations only."""
    closed = []

    def open_input(path, flags):
        if str(path) != '/etc/machine-id' or flags != os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK:
            raise AssertionError('stock machine-id boundary changed')
        return 71

    fixture_os = SimpleNamespace(O_RDONLY=os.O_RDONLY, O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK,
                                 open=open_input, fstat=lambda fd: info, lstat=lambda path: info,
                                 read=lambda fd, size: contents[:size], close=closed.append)

    def fixture_import(name, *args, **kwargs):
        if name == 'os':
            return fixture_os
        if name == 'sys':
            return SimpleNamespace(platform='linux')
        return builtins.__import__(name, *args, **kwargs)

    yield {**vars(builtins), '__import__': fixture_import}, closed



def controlled_drop_until_worker(source, *, var_mode=0o1777):
    """Execute the original whole guard; substitute only its OS boundaries."""
    credentials = {'uid': (0, 0, 0), 'gid': (0, 0, 0)}
    boundaries = {'descriptors': {}, 'launches': [], 'drops': []}
    root_names = ('/', '/home', '/home/kardinal', '/home/kardinal/.config')
    owners = {name: [0, 0] for name in root_names}

    def open_dir(name, flags, dir_fd=None):
        assert flags == os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = boundaries['descriptors'].get(dir_fd, '')
        path = str(PurePosixPath(parent, name))
        assert path in root_names
        fd = len(boundaries['descriptors']) + 10
        boundaries['descriptors'][fd] = path
        return fd

    def metadata(path):
        if path in owners:
            uid, gid = owners[path]
            return SimpleNamespace(st_dev=12, st_ino=root_names.index(path) + 1, st_uid=uid, st_gid=gid,
                                   st_mode=stat.S_IFDIR | (0o700 if path.endswith(('kardinal', '.config')) else 0o755))
        assert path in ('/tmp', '/var/tmp')
        return SimpleNamespace(st_dev=(15 if path=='/tmp' else 16), st_ino=1, st_uid=0, st_gid=0,
                               st_mode=stat.S_IFDIR | (0o1777 if path=='/tmp' else var_mode))

    def perf(path):
        assert path == '/var/tmp'
        return SimpleNamespace(f_flag=0, f_blocks=16384, f_frsize=4096)

    class FixturePath(PurePosixPath):
        def read_text(self):
            if self.name in ('uid_map','gid_map'):
                assert self.parent == PurePosixPath('/proc/self')
                return '0 100000 1\n1000 1000 1\n'
            assert self == PurePosixPath('/proc/self/mountinfo')
            return '1 0 0:1 / / rw - tmpfs tmpfs rw\n'

        def resolve(self, *, strict):
            assert strict and self.name == 'python'
            return self

        def is_file(self):
            return self.name=='python'

    def launch(argv, **kwargs):
        assert len(boundaries['descriptors'])==0
        assert credentials['uid']==credentials['gid']==(1000,1000,1000)
        assert boundaries['drops']==[(38,1,0,0,0)]
        boundaries['launches'].append((argv, kwargs))

    def prctl(*call):
        boundaries['drops'].append(call)
        return 0

    def clear_groups(groups):
        assert groups == []

    fixture_os=SimpleNamespace(O_RDONLY=os.O_RDONLY,O_DIRECTORY=os.O_DIRECTORY,O_NOFOLLOW=os.O_NOFOLLOW,
        W_OK=os.W_OK,X_OK=os.X_OK,ST_RDONLY=1,getresuid=lambda:credentials['uid'],getresgid=lambda:credentials['gid'],
        getgroups=lambda:[],setgroups=clear_groups,
        setresuid=lambda *ids:credentials.update(uid=ids),setresgid=lambda *ids:credentials.update(gid=ids),
        open=open_dir,close=boundaries['descriptors'].pop,fstat=lambda fd:metadata(boundaries['descriptors'][fd]),
        stat=lambda name,dir_fd,follow_symlinks:metadata(str(PurePosixPath(boundaries['descriptors'][dir_fd],name))),
        lstat=metadata,statvfs=perf,path=SimpleNamespace(lexists=lambda path:path=='/var/tmp'),
        chdir=lambda path:None,access=lambda path,mode:True,environ={'HOME':'/home/kardinal'},
        fchown=lambda fd,uid,gid:owners.update({boundaries['descriptors'][fd]:[uid,gid]}))
    imports={'os':fixture_os,'pathlib':SimpleNamespace(Path=FixturePath),'stat':stat,'hashlib':hashlib,
        'ctypes':SimpleNamespace(CDLL=lambda *a,**kw:SimpleNamespace(prctl=prctl)),
        'pwd':SimpleNamespace(getpwuid=lambda uid:SimpleNamespace(pw_name='kardinal',pw_uid=1000,pw_gid=1000,pw_dir='/home/kardinal')),
        'subprocess':SimpleNamespace(Popen=launch,PIPE=-1),'sys':SimpleNamespace(argv=['drop','qualification'])}
    def read_status(path, *, encoding):
        assert path=='/proc/self/status' and encoding=='ascii'
        return io.StringIO('CapEff: 0\nCapPrm: 0\nCapAmb: 0\n')
    namespace={'__builtins__':{**vars(builtins),'__import__':lambda name,*a,**kw:imports[name],'open':read_status},
               'WORKER':'bounded fixture worker','WORKER_SHA':sha(b'bounded fixture worker'),'SOURCE_LOADER':'inert'}
    try:
        exec(compile(source,'<held stock namespace drop through worker boundary>','exec'),namespace)
    except RuntimeError as error:
        return boundaries,str(error)
    return boundaries,None


@unittest.skipUnless(os.name == 'posix', 'stock POSIX source and socket directory custody')
class LinuxValidationNamespaceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = FIXTURE.read_bytes()
        if sha(raw) != FIXTURE_SHA256:
            raise ValueError('namespace decision fixture changed')
        cls.cases = json.loads(raw)

    def test_preserved_before_decisions_fail_all_five_positive_oracles(self):
        if not red_gate.red_required(self, FIXTURE):
            return
        names = (
            'test_mount_decision_reaches_stock_trusted_root',
            'test_source_admission_reaches_stock_owned_adapter',
            'test_dual_map_avoids_redundant_policy_write',
            'test_sdk_and_cache_fd_mount_ancestors_remain_searchable',
            'test_source_delta_preserves_verified_physical_mode',
        )
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, {'VPN_CONTROL_NAMESPACE_CONTRACT_BEFORE': '1'}):
            unittest.TestSuite(type(self)(name) for name in names).run(result)
        self.assertEqual(5, result.testsRun)
        self.assertEqual([], result.errors)
        self.assertEqual(5, len(result.failures), result.failures)
        traces = '\n'.join(trace for _, trace in result.failures)
        for original in ('--setgroups=deny', 'master_socket_root_unavailable',
                         'expected_source_bootstrap_missing', 'nonsearchable synthetic SDK/cache ancestors',
                         'final_delta_beforeimage_changed'):
            self.assertIn(original, traces)

    def test_mount_decision_reaches_stock_trusted_root(self):
        case = self.cases['mount']
        before_args = evaluate(case['before'], collect=lambda argv: argv, ROOT='/fixture/repository',
                               HOME=Path('/fixture/home'), OWN='private', env=[], system=[], STOCK_PROBE='inert')['old']
        mounted = evaluate(case['after'], fd=17, DROP='inert', operation='fixture', host={}, json=json, root='/fixture/repository')['argv']
        mapped = evaluate(case['mapped'], collect=lambda argv, fds: (argv, fds), MAPPED='inert', work=17,
                          sys=SimpleNamespace(argv=['runner', 'fixture']), parent_fact={}, json=json)['corrected']
        self.assertEqual((17,), mapped[1])
        self.assertIn('--setuid=0', mapped[0])
        self.assertEqual('1000', before_args[before_args.index('--uid') + 1])
        self.assertEqual(case['actualUIDMap'], case['actualGIDMap'])
        self.assertEqual([[0, 100000, 1], [1000, 1000, 1]], case['actualUIDMap'])
        self.assertEqual((None, case['beforeReason']), stock_socket_root(case['beforeRoots']))

        select_before = os.environ.get('VPN_CONTROL_NAMESPACE_CONTRACT_BEFORE') == '1'
        argv, native_roots = ((before_args, case['beforeRoots']) if select_before
                             else (mounted, case['afterRoots']))
        tmpfs = argv.index('/tmp') - 1
        self.assertEqual(['--tmpfs', '/tmp'], argv[tmpfs:tmpfs+2])
        mode = case['beforeRoots']['/tmp']['mode']
        if '--perms' in argv[:tmpfs]:
            start = argv.index('--perms')
            mode = argv[start + 1]
            self.assertEqual(['--perms', mode, '--size', '67108864'], argv[start:tmpfs])
        observed = {**native_roots['/tmp'], 'mode': mode}
        roots = {**native_roots, '/tmp': observed}
        self.assertEqual((case['afterRoot'], None), stock_socket_root(roots))
        for change in ({'uid': 1000}, {'mode': '0777'}):
            modified = {**roots, '/tmp': {**observed, **change}}
            self.assertEqual((None, case['beforeReason']), stock_socket_root(modified))

    def test_source_admission_reaches_stock_owned_adapter(self):
        case = self.cases['admission']
        paths = {str(REPOSITORY / name): sha((REPOSITORY / name).read_bytes()) for name in case['fixedPaths']}
        source = REPOSITORY / 'agent_tools/readiness_ssh_master.py'
        observed = []

        def observe(adapter):
            self.assertEqual('agent_tools.readiness_ssh_master', adapter.__name__)
            self.assertEqual(str(source), adapter._module.__file__)
            adapter._session.guard()
            observed.append(adapter._session)

        inputs = {'ROOT': REPOSITORY, 'loader': loader, 'SOURCE': source, 'SOURCE_SHA': sha(source.read_bytes()),
                  'EXPECTED_SOURCES': paths, 'observe': observe}
        with self.assertRaisesRegex(ValueError, '^expected_source_bootstrap_missing$'):
            evaluate(case['before'] + '    observe(master)\n', **inputs)
        self.assertEqual([], observed)
        arm = 'before' if os.environ.get('VPN_CONTROL_NAMESPACE_CONTRACT_BEFORE') == '1' else 'after'
        try:
            evaluate(case[arm] + '    observe(master)\n', **inputs)
        except ValueError as refusal:
            self.fail(f'stock source admission refused: {refusal}')
        session, = observed
        self.assertTrue(session.closed)
        self.assertIsNone(loader._ACTIVE.get())

    def test_dual_map_avoids_redundant_policy_write(self):
        case = self.cases['mapping']
        self.assertEqual(1, case['oldNativeReturnCode'])
        self.assertEqual('unshare: write failed /proc/self/setgroups: Operation not permitted\n', case['oldNativeError'])
        self.assertEqual(0, case['newNativeReturnCode'])
        self.assertEqual([[0, 0, 0], [1000, 1000, 1000]], case['newNativeEffectiveUIDs'])
        self.assertEqual(['allow', 'allow'], case['newNativePolicies'])
        self.assertEqual([[], []], case['newNativeSupplementaryGroups'])

        arm = 'before' if os.environ.get('VPN_CONTROL_NAMESPACE_CONTRACT_BEFORE') == '1' else 'after'
        selected = evaluate(case[arm])['ARGV']
        self.assertEqual('/usr/bin/unshare', selected[0])
        # Retain the application's real argv at the executable boundary. The
        # recorder is inert and does not claim to implement the Linux kernel.
        capture = subprocess.run([sys.executable, '-I', '-B', '-c', 'import json,sys;print(json.dumps(sys.argv[1:]))',
                                  *selected[1:]], check=True, capture_output=True, timeout=5)
        self.assertEqual(b'', capture.stderr)
        self.assertEqual(['--user', '--map-current-user', '--map-users=0:100000:1', '--map-groups=0:100000:1',
                          '--setgid=0', '--setuid=0', '--', '/usr/bin/python3', '-I', '-B', '-c'],
                         json.loads(capture.stdout))


    def test_sdk_and_cache_fd_mount_ancestors_remain_searchable(self):
        case = self.cases['sdkAncestors']
        arm = 'before' if os.environ.get('VPN_CONTROL_NAMESPACE_CONTRACT_BEFORE') == '1' else 'after'
        renderer = case[arm]
        self.assertEqual(case[arm + 'RendererSha256'], sha(renderer.encode()))
        self.assertEqual([0, 0], case['virtualParentOwnership'])
        self.assertEqual([1000, 1000], case['mappedWorkerIdentity'])
        self.assertEqual([], case['supplementaryGroups'])
        parts = evaluate(renderer)
        fake_fds = {role: fd for fd, (role, _, _) in enumerate(parts['MOUNTS'], 3)}
        resources = {'memAvailableBytes': 16 * 1024**3, 'hostTmpAvailableBytes': 8 * 1024**3}
        argv = parts['build_bwrap_argv'](fake_fds, 'pass', '0' * 64, 1, 'failed', [], resources, None)
        setup = argv[:argv.index('--')]
        expected = {PurePosixPath(path) for path in case['publicAncestorPaths']}

        def implicit_parent_mode(setup_perms):
            # bubblewrap.c applies these reductions after zero-init of FD binds.
            mode = case['defaultParentPermissions']
            if not setup_perms & 0o070:
                mode &= ~0o050
            if not setup_perms & 0o007:
                mode &= ~0o005
            return mode

        with tempfile.TemporaryDirectory() as scratch:
            actual = {}

            def create(path, mode):
                if path not in expected or path in actual:
                    return
                owned = Path(scratch).joinpath(*path.parts[1:])
                owned.mkdir()
                owned.chmod(mode)  # Reproduce bubblewrap's local umask(0) without changing ours.
                actual[path] = owned

            for index, option in enumerate(setup):
                if option not in ('--dir', '--bind-fd', '--ro-bind-fd'):
                    continue
                directory = option == '--dir'
                target = PurePosixPath(setup[index + (1 if directory else 2)])
                if directory:
                    setup_perms = int(setup[index - 1], 8) if setup[index - 2] == '--perms' else 0o755
                else:
                    setup_perms = case['implicitFdBindSetupPermissions']
                for parent in reversed(target.parents):
                    create(parent, implicit_parent_mode(setup_perms))
                if directory:
                    create(target, setup_perms)
            modes = {str(path): stat.S_IMODE(leaf.stat().st_mode) for path, leaf in actual.items()}
            self.assertEqual({str(path): 0o755 for path in expected}, modes,
                             'nonsearchable synthetic SDK/cache ancestors')


    def fidelity_argv(self):
        raw = FIDELITY_FIXTURE.read_bytes()
        self.assertEqual(FIDELITY_FIXTURE_SHA256, sha(raw))
        case = json.loads(raw)
        arm = 'before' if os.environ.get('VPN_CONTROL_NAMESPACE_FIDELITY_BEFORE') == '1' else 'after'
        source = case['renderer'][arm]
        self.assertEqual(case['renderer'][arm + 'ProjectedSha256'], sha(source.encode()))
        parts = evaluate(source)
        fds = {role: fd for fd, (role, _, _) in enumerate(parts['MOUNTS'], 3)}
        if arm == 'after':
            fds['machineIdData'] = 200
        resources = {'memAvailableBytes': 16 * 1024**3, 'hostTmpAvailableBytes': 8 * 1024**3}
        argv = parts['build_bwrap_argv'](fds, 'pass', '0' * 64, 1, 'failed', [], resources, None)
        return case, argv[:argv.index('--')]

    def test_private_var_tmp_supplies_historical_fixture_parent(self):
        case, argv = self.fidelity_argv()
        self.assertEqual('/var/tmp', case['fixtureParent'])
        self.assertEqual(['/tmp'], [argv[i + 1] for i, flag in enumerate(argv) if flag == '--tmpfs'
                                    and argv[i + 1] == '/tmp'])
        with tempfile.TemporaryDirectory() as scratch:
            expected = Path(scratch) / case['fixtureParent'].removeprefix('/')
            expected.parent.mkdir()
            for position, flag in enumerate(argv):
                if flag == '--tmpfs' and argv[position + 1] == case['fixtureParent']:
                    self.assertEqual(['--perms', '1777', '--size', '67108864'], argv[position - 4:position])
                    expected.mkdir()
                    expected.chmod(int(argv[position - 3], 8))
            try:
                with tempfile.TemporaryDirectory(dir=expected) as case_dir:
                    self.assertEqual(expected, Path(case_dir).parent)
            except FileNotFoundError as refusal:
                self.fail(f'historical /var/tmp fixture parent unavailable: {refusal.errno}')
            self.assertEqual(0o1777, stat.S_IMODE(expected.stat().st_mode))

    def test_readonly_machine_id_copy_passes_stock_host_identity_guard(self):
        case, argv = self.fidelity_argv()
        body = b'123456789abcdef0123456789abcdef0\n'
        old_uid = case['beforeMappedOwner']
        real = managed_create.host_machine
        etc_read = next(i for i in range(len(argv)) if argv[i:i+3] == ['--ro-bind', '/etc', '/etc'])
        copy_at = [i for i, flag in enumerate(argv) if flag == '--ro-bind-data'
                   and argv[i + 2] == '/etc/machine-id']
        if copy_at:
            position, = copy_at
            self.assertLess(etc_read, position)
            self.assertEqual(['--perms', '0444', '--ro-bind-data', '200', '/etc/machine-id'],
                             argv[position - 2:position + 3])
        uid, mode = (0, 0o444) if copy_at else (old_uid, 0o644)

        def read_stock(owner, permissions, contents):
            info = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | permissions,
                                   st_uid=owner, st_gid=owner, st_size=len(contents), st_mtime_ns=3, st_ctime_ns=4)
            with _machine_id_inputs(info, contents) as (builtins_view, closed):
                probe = FunctionType(real.__code__, {**real.__globals__, '__builtins__': builtins_view})
                try:
                    return probe()
                finally:
                    self.assertEqual([71], closed)

        try:
            value = read_stock(uid, mode, body)
        except ValueError as refusal:
            self.fail(f'stock machine-id refused: {refusal}')
        self.assertEqual(body.decode('ascii').strip(), value)
        for bad_owner, bad_mode, bad_bytes in ((old_uid, mode, body), (uid, 0o466, body),
                                               (uid, mode, b'invalid\n')):
            with self.assertRaisesRegex(ValueError, '^windows_managed_host_machine_unknown$'):
                read_stock(bad_owner, bad_mode, bad_bytes)

    def test_preserved_drop_accepts_qualified_var_tmp_and_reaches_worker(self):
        raw=FIDELITY_FIXTURE.read_bytes()
        self.assertEqual(FIDELITY_FIXTURE_SHA256,sha(raw))
        case=json.loads(raw)['drop']
        before=case['before']
        after=case['after']
        self.assertEqual(case['beforePrefixSha256'],sha(before.encode()))
        self.assertEqual(case['afterPrefixSha256'],sha(after.encode()))
        old, reason=controlled_drop_until_worker(before)
        self.assertEqual('unexpected_var_tmp_namespace_path',reason)
        self.assertEqual([],old['launches'])
        self.assertEqual({},old['descriptors'])
        use_old=os.environ.get('VPN_CONTROL_NAMESPACE_FIDELITY_BEFORE')=='1'
        selected, reason=controlled_drop_until_worker(before if use_old else after)
        self.assertIsNone(reason,reason)
        self.assertEqual({},selected['descriptors'])
        launch, = selected['launches']
        self.assertEqual('managed-source',launch[0][5])
        self.assertEqual(sha(b'bounded fixture worker'),launch[0][6])
        for mode in (0o755,0o777):
            refused, reason=controlled_drop_until_worker(after,var_mode=mode)
            self.assertEqual('unexpected_var_tmp_namespace_path',reason)
            self.assertEqual([],refused['launches'])
            self.assertEqual({},refused['descriptors'])

    def test_namespace_renderer_admits_native_utf8_path_locale(self):
        case, argv = self.fidelity_argv()
        settings = {argv[i + 1]: argv[i + 2] for i, flag in enumerate(argv) if flag == '--setenv'}
        active = settings.get('LC_ALL', settings.get('LANG'))
        combinations = case['locale']['nativeCasesByLocale'][active]
        observed = []
        for item in combinations:
            stdout = item['stdout'].encode('ascii')
            terminal = item['exit']
            self.assertEqual(item['stdoutSha256'], sha(stdout))
            self.assertEqual(item['exitSha256'], sha(item['rawExit'].encode('ascii')))
            self.assertEqual(terminal, json.loads(item['rawExit']))
            self.assertTrue(terminal['closureProved'])
            self.assertTrue(terminal['stdoutEof'] and terminal['stderrEof'])
            self.assertEqual(item['stdoutSha256'], terminal['streams']['stdout']['sha256'])
            observed.append((terminal['returnCode'], stdout.splitlines()[0].split(b'|')[-1]))
        self.assertEqual([(0, b'roundtrip'), (0, b'roundtrip')], observed,
                         f'native Java path observations under {active}: {observed!r}')
        self.assertEqual({'LC_ALL': 'C.UTF-8', 'LANG': 'C.UTF-8'},
                         {key: settings[key] for key in ('LC_ALL', 'LANG')})

    def test_preserved_namespace_fidelity_decisions_fail_all_four_positive_oracles(self):
        if not red_gate.red_required(self, FIDELITY_FIXTURE):
            return
        names = ('test_private_var_tmp_supplies_historical_fixture_parent',
                 'test_readonly_machine_id_copy_passes_stock_host_identity_guard',
                 'test_preserved_drop_accepts_qualified_var_tmp_and_reaches_worker',
                 'test_namespace_renderer_admits_native_utf8_path_locale')
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, {'VPN_CONTROL_NAMESPACE_FIDELITY_BEFORE': '1'}):
            unittest.TestSuite(type(self)(name) for name in names).run(result)
        self.assertEqual(4, result.testsRun)
        self.assertEqual([], result.errors)
        self.assertEqual(4, len(result.failures), result.failures)
        traces = '\n'.join(trace for _, trace in result.failures)
        for identity in ('historical /var/tmp fixture parent unavailable', 'windows_managed_host_machine_unknown',
                         'unexpected_var_tmp_namespace_path', 'native Java path observations under C'):
            self.assertIn(identity, traces)

    def test_source_delta_preserves_verified_physical_mode(self):
        case = self.cases['sourceDeltaBeforeMode']
        worker_guard = case['workerGuard']
        self.assertEqual(case['workerGuardSha256'], sha(worker_guard.encode()))
        self.assertEqual(1, worker_guard.count('info.st_uid == 1000'))
        # The oracle checks ownership with the actual local UID. The worker uses
        # its stock UID and full source fingerprint gates during native execution.
        guard = dedent(worker_guard).replace('info.st_uid == 1000', 'info.st_uid == fixture_uid')

        def require(condition, reason):
            if not condition:
                raise RuntimeError(reason)

        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            path = root / 'public.py'
            expected = b'# unchanged public source bytes\n'
            path.write_bytes(expected)
            path.chmod(0o600)
            git_env = {'PATH': os.environ.get('PATH', os.defpath), 'HOME': scratch, 'LC_ALL': 'C',
                       'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0'}

            def git(*args):
                argv = ['git', '-c', 'core.hooksPath=' + os.devnull, '-c', 'commit.gpgsign=false',
                        '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', *args]
                return subprocess.run(argv, cwd=root, env=git_env, check=True, capture_output=True,
                                      stdin=subprocess.DEVNULL, timeout=5).stdout

            git('init', '-q', '--template=')
            git('add', '--', path.name)
            git('commit', '-qm', 'Public mode fixture')
            self.assertEqual(b'100644', git('ls-tree', 'HEAD', '--', path.name).split()[0])
            old = evaluate(case['before'], name=path.name, base={'paths': {}, 'modes': {}}, git=git, sha=sha)
            self.assertEqual((sha(expected), 0o644), (old['old'], old['mode']))

            def identity(info):
                return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns)

            named = path.lstat()
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as handle:
                owned = os.fstat(handle.fileno())
                self.assertTrue(stat.S_ISREG(owned.st_mode))
                self.assertEqual((os.getuid(), 1), (owned.st_uid, owned.st_nlink))
                snapshot = handle.read(len(expected) + 1)
                self.assertEqual(identity(named), identity(owned))
                self.assertEqual(identity(owned), identity(os.fstat(handle.fileno())))
                self.assertEqual(identity(owned), identity(path.lstat()))
            verified = {'sha256': sha(snapshot), 'mode': stat.S_IMODE(owned.st_mode)}
            self.assertEqual({'sha256': sha(expected), 'mode': 0o600}, verified)
            select_before = os.environ.get('VPN_CONTROL_NAMESPACE_CONTRACT_BEFORE') == '1'
            selected = old if select_before else evaluate(case['after'], old=old['old'], verified=verified)
            inputs = {'path': path, 'sha': sha, 'stat': stat, 'require': require, 'fixture_uid': os.getuid()}
            try:
                evaluate(guard, **inputs, row={'beforeMode': selected['mode'], 'beforeSha256': selected['old']})
            except RuntimeError as error:
                self.fail(str(error))

            wrong_hash = sha(b'different public source bytes')
            with self.assertRaisesRegex(RuntimeError, '^physical_beforeimage_does_not_match_git_blob$'):
                evaluate(case['after'], old=old['old'], verified={**verified, 'sha256': wrong_hash})
            with self.assertRaisesRegex(RuntimeError, '^final_delta_beforeimage_changed$'):
                evaluate(guard, **inputs, row={'beforeMode': selected['mode'], 'beforeSha256': wrong_hash})
            self.assertEqual(expected, path.read_bytes())
            self.assertEqual(identity(owned), identity(path.lstat()))


if __name__ == '__main__':
    unittest.main()
