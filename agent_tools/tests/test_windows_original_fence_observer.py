"""Routine genuine SDK recovery on an owned synthetic Windows evidence tree."""
import ast
import base64
from contextlib import contextmanager
from dataclasses import replace
import errno
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import types
import unittest
from uuid import UUID, uuid4, uuid5

from agent_tools import dispatch_source_closure
from agent_tools.source_module_loader import SourceSession
from agent_tools.tests.test_windows_original_fence_capture import OwnedProcess, frozen, load_fixture
from agent_tools.tests.test_windows_original_fence_kernel import sdk_stage

ROOT = Path(__file__).resolve().parents[2]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def generation(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def create(path, value):
    raw = value if type(value) is bytes else canonical(value)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    return raw


def raw_row(raw, generation):
    return {'present': True, 'rawBase64': base64.b64encode(raw).decode(), 'sha256': sha(raw),
            'generation': generation, 'bytes': len(raw)}


def fixture_binding():
    return {'provider': 'raw-qemu-windows', 'uri': None, 'domain': None, 'xmlSha256': None,
            'spec': {'deploymentId': '7fb3fd62-699e-4478-9bd0-498a61efb91c', 'host': 'lab-one',
                     'root': '/owned/new-a', 'memoryMiB': 6144, 'cpus': 4, 'diskGiB': 96, 'vncPort': 5941,
                     'headroomMiB': 8192, 'assets': {name: {'path': '/media/' + name, 'bytes': 1234, 'sha256': 'ab' * 32}
                      for name in ('installer', 'drivers', 'firmwareCode', 'firmwareVars')}},
            'setup': {'imageName': 'Windows 11 Pro', 'locale': 'en-US', 'user': 'recovery', 'administrator': 'recoveryadmin'},
            'context': {'hostBootId': '25515f23-b966-4c3a-ae63-d38452375578', 'pending': []}}


@lru_cache(maxsize=1)
def snapshot_paths():
    paths = dispatch_source_closure.closure(['readiness_windows'], ROOT / 'agent_tools')
    return sorted(set(paths) | {'scripts/native_fixture_storage.py', 'scripts/version_metadata.py'})


@contextmanager
def owner_sources(variant):
    with tempfile.TemporaryDirectory(prefix='routine-fence-sdk-', dir=Path('/tmp').resolve()) as directory:
        root = Path(directory)
        for relative in snapshot_paths():
            dst = root / relative
            dst.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            shutil.copyfile(ROOT / relative, dst)
        if variant in {'before-hook', 'before-empty'}:
            (root / 'agent_tools/readiness_windows.py').write_bytes(frozen('readiness_windows.before.source'))
        if variant == 'before-parser':
            (root / 'agent_tools/readiness_windows_original_fence.py').write_bytes(frozen('receipt-parser.before.source'))
        session = SourceSession(root / 'agent_tools', 'readiness_windows')
        prefix = session.prefix
        try:
            yield session, root
        finally:
            try:
                session.guard()
            finally:
                fds = list(session.held.fds)
                session.close()
            assert session.closed
            for fd in fds:
                try:
                    os.fstat(fd)
                except OSError as error:
                    assert error.errno == errno.EBADF
                else:
                    raise AssertionError('original_fence_source_fd_leaked')
            assert not any(name == prefix or name.startswith(prefix + '.') for name in sys.modules)


def fixture_callback(root, windows, pending, original, expected, scope, program, *, alter=None):
    """Synthetic Linux evidence producer for exercising the production parser and journal."""
    runtime = root / '.runtime'; runtime.mkdir(exist_ok=True, mode=0o700)
    base = runtime / ('receipt-' + uuid4().hex); base.mkdir(mode=0o700)
    evidence = base / 'direct'; evidence.mkdir(mode=0o700)
    original_scope = {'operationId': original, **pending}
    native = str(uuid5(UUID(scope['spec']['deploymentId']), pending['recoveryId']))
    distinct = str(uuid4()); correlation = expected['correlationId']
    receipt = {key: value for key, value in expected.items() if key != 'facts'}
    receipt['directory'] = '/tmp/vpn-control-auto-' + correlation
    staged = canonical(receipt)
    receipt_gen = list(receipt['generation']); receipt_gen[1] += 30_000; receipt_gen[6] = len(staged)
    stage_raw = raw_row(staged, receipt_gen)
    program_row = raw_row(program, receipt['generation'])
    record = {'schemaVersion': 1, 'kind': 'automatic_original_execution_cancelled', 'originalCorrelationId': correlation,
              'originalProgramSha256': sha(program), 'originalStageReceiptSha256': sha(staged),
              'binding': original_scope, 'replayAllowed': False}
    slot_body = canonical(record)
    slot_gen = list(receipt_gen); slot_gen[1] += 1; slot_gen[6] = len(slot_body)
    slot = raw_row(slot_body, slot_gen)
    native_prefix = 'readiness-' + native + '-wake-admission'
    native_names = ['readiness-recovery-' + pending['recoveryId'] + suffix for suffix in ('.intent.json', '.result.json')]
    native_names += [native_prefix + suffix for suffix in ('.intent.json', '.ack.json', '.terminal.json', '.observed-terminal.json', '.closed.json')]
    reply = {'kind': 'original-wake-automatic-fence', 'state': 'fenced', 'guardsClosed': True, 'noInputPowerCapture': True,
             'replayAllowed': False, 'errors': [], 'originalOperationId': native, 'recoveryId': pending['recoveryId'],
             'fenceOperationId': distinct, 'machine': scope['spec']['deploymentId'], 'hostBoot': scope['context']['hostBootId'],
             'stageDirectoryPresent': True,
             'records': {'automatic/receipt.json': stage_raw, 'automatic/program.source': program_row,
                         'automatic/execution-intent.json': slot, **{'host/' + name: {'present': False} for name in native_names}},
             'fence': {'state': 'FENCED', 'record': record, 'recordSha256': slot['sha256'], 'slotGeneration': slot_gen,
                       'stageReceiptGeneration': receipt_gen, 'stageReceiptSha256': sha(staged), 'durableFileAndDirectory': True}}
    declared = {'EXPECTED': expected['facts'], 'EXPECTED_FIVE': [{**expected['facts']['actor'], 'pid': i} for i in range(1, 6)],
                'SPEC': scope['spec'], 'SETUP': scope['setup'], 'CONTEXT': scope['context'], 'FENCE_BINDING': original_scope,
                'FENCE_OPERATION': distinct, 'OPERATION': native, 'RECOVERY_ID': pending['recoveryId'],
                'ORIGINAL_STAGE': receipt, 'ORIGINAL_RECEIPT_GENERATION': receipt_gen}
    source = 'a' * 40
    if alter == 'durability':
        reply['fence']['durableFileAndDirectory'] = False
    elif alter == 'native':
        reply['originalOperationId'] = str(uuid4())
    elif alter == 'actor':
        declared['EXPECTED'] = {**declared['EXPECTED'], 'actor': {**declared['EXPECTED']['actor'], 'pid': 30}}
    elif alter == 'program':
        reply['records']['automatic/program.source'] = raw_row(program + b'changed', [*receipt['generation'][:6], len(program + b'changed'), 0, 0])
    elif alter == 'slot':
        reply['records']['automatic/execution-intent.json'] = {**slot, 'rawBase64': base64.b64encode(b'not a claim').decode()}
    artifact_paths = {role: evidence / name for role, (name, _) in windows.original_fence._EVIDENCE.items()}
    artifact_paths.update({key: base / (key + '.fixture') for key in ('caller', 'go', 'configuration', 'program')})
    host_program = create(artifact_paths['program'], ('\n'.join(f'{key}={value!r}' for key, value in declared.items()) + '\n').encode())
    caller = create(artifact_paths['caller'], b'# Only an inert local test caller specimen.\n')
    configuration = create(artifact_paths['configuration'], {'state': 'OFFLINE_REVIEW_REQUIRES_EXACT_ROOT_GO',
        'program': {'path': str(artifact_paths['program']), 'sha256': sha(host_program)}, 'hostRecords': {'hostBoot': reply['hostBoot'],
        'originalStage': {name: {key: row[key] for key in ('bytes', 'generation', 'sha256')}
                          for name, row in (('receipt.json', stage_raw), ('program.source', program_row))}}})
    go = {'schema': 'root-original4753-automatic-fence-go/v1', 'callerSha256': sha(caller), 'configSha256': sha(configuration),
          'hostProgramSha256': sha(host_program), 'sourceCommit': source, 'machine': scope['spec']['deploymentId'],
          'originalOperationId': original, 'nativeOperationId': native, 'fenceOperationId': distinct,
          'originalCorrelationId': correlation, **pending, 'oneMetadataClaim': True, 'maxTargetSubmissions': 1,
          'executionSlot': receipt['directory'] + '/execution-intent.json', 'noWakeInputPowerCredentialOrReplay': True,
          'custodyDirectory': str(evidence)}
    if alter == 'boolean-attempt':
        go['attempt'] = True
    go_bytes = create(artifact_paths['go'], go)
    artifacts = {'authorization': {'rootGoSha256': sha(go_bytes), **go},
                 'publication': {'exactSourceCommit': 'd' * 40 if alter == 'source' else source,
                                 'observedRefs': {'refs/heads/dev': source},
                                 'arbitraryRefsOrAncestorAccepted': False, 'exactMatchingAllowedRefs': ['refs/heads/dev']},
                 'submission': {'sourceCommit': source, 'hostProgramSha256': sha(host_program), 'argvBytes': 731,
                                'argvSha256': '1' * 64, 'stageFallback': False, 'replayAllowed': False,
                                'route': {'correlationId': 'd' * 32, 'receiptSha256': '4' * 64}},
                 'closure': {'allOwnedFdsClosed': True, 'namespaceClosed': True, 'count': 12}}
    # Use the real fixed collector with an inert local stdout producer.
    data = canonical(reply)
    local = OwnedProcess()
    collector = load_fixture('callback-fixed.source')
    args = [sys.executable, '-I', '-B', '-c', f'import sys; sys.stdout.buffer.write({data!r})']
    callback, captured = collector.collect_one(local, args, evidence, 3)
    assert len(local.launches) == 1
    child = local.launches[0]
    assert child.poll() == 0 and child.stdout.closed and child.stderr.closed
    assert captured['stdout'] == data and callback['processReaped'] and callback['returnCode'] == 0
    artifacts['final'] = {'state': 'DIRECT_FENCE_PROVED', 'callbackSha256': sha(data), 'sourceCommit': source,
                          'rootGoSha256': sha(go_bytes), 'originalJournalChanged': False, 'wakeSubmitted': False, 'replayAllowed': False}
    for key, value in artifacts.items():
        create(artifact_paths[key], value)
    pins = {key: {'generation': generation(path.lstat()), 'sha256': sha(path.read_bytes()),
                  'relativePath': path.relative_to(root).as_posix()} for key, path in artifact_paths.items()}
    registry = root / windows.original_fence._REGISTRY / native
    registry.mkdir(mode=0o700, parents=True, exist_ok=True)
    registry.parent.chmod(0o700)
    path = registry / '1.json'
    create(path, {'schemaVersion': 1, 'kind': 'windows-direct-original-fence-registration',
                  'binding': pending, 'nativeOperationId': native, 'pins': pins})
    return path, artifact_paths, sha(data)


@unittest.skipUnless(sys.platform.startswith('linux') or sys.platform == 'darwin', 'POSIX staged source and SDK journal')
class OriginalFenceObserverRoutine(unittest.TestCase):
    def exercise(self, variant, *, empty):
        with owner_sources(variant) as (source, root):
            windows = source.module
            sdk, providers = windows.readiness, windows.providers
            if variant == 'before-empty':
                windows.original_fence = source.load('readiness_windows_original_fence')
            journal = root / 'recovery'; journal.mkdir(mode=0o700)
            pending = {}
            operation = str(uuid4()); setup = fixture_binding(); sid = 'S-1-5-21-1-2-3-1004'
            boot = 'owned-boot'; session_id = '2:10'; target_program = b'# owned test staged data\n'
            backend = windows.WindowsBackend(root, setup, sid, capabilities=frozenset({'wake_display'}))
            self.addCleanup(backend.close)
            actor = {'pid': 1, 'startTicks': 10, 'commandSha256': 'd' * 64}
            facts = {'actor': actor, 'provider': 'raw-qemu-windows', 'hostBoot': setup['context']['hostBootId'],
                     'controlConnection': 'owned-qmp', 'sessionFacts': {'boot': boot, 'tokenSid': sid, 'session': {'SessionId': 2, 'Logon': 10}}}

            # An intentionally delayed local observation exercises setup on a
            # real clock in the before-hook case and its matching fixed case.
            delay_setup = not empty

            def observe(requirements, deadline):
                nonlocal delay_setup
                if delay_setup:
                    delay_setup = False
                    time.sleep(0.75)
                backend.last_facts = facts
                return sdk.Observation(backend.target, backend.machine, connection='local-connection', boot=boot,
                        account=sid, session=session_id, transport='ready', guest='running', guest_agent=True,
                        ordinary_session='ready', display='sleeping', trusted=True, owned=True, integrity=True)

            def submit(action, identity, observed, deadline, attempt, digest):
                self.assertFalse(pending)
                pending.update(recoveryId=identity, attempt=attempt, dispatchDigest=digest)
                dispatch_path = journal / f'dispatch-{identity}-{attempt}.json'
                consumed = json.loads(dispatch_path.read_bytes())
                expected_dispatch = {'action': action, 'originalOperationId': operation, **pending}
                self.assertEqual(expected_dispatch, {key: consumed[key] for key in expected_dispatch})
                stage = root / 'stage'; stage.mkdir(mode=0o700)
                pending_sources['receipt'] = {**sdk_stage(uuid4().hex, target_program, dict(os.environ, TMPDIR=str(stage))), 'facts': facts}

            pending_sources = {}
            backend.observe = observe
            backend.recover_attempt = submit
            adapter = windows.WindowsAdapter('raw-qemu-windows', backend.target, backend.machine, backend)
            required = frozenset({'transport', 'guest', 'guest_agent', 'ordinary_session', 'interactive_desktop'})
            req = sdk.Requirements(required, frozenset({'wake_display'}))
            recovery_journal = sdk.RecoveryJournal(journal)
            # End setup after the real dispatch and stage receipt. The read-only
            # observer below starts with a new context and the same durable journal.
            context = sdk.Context(backend.target, backend.machine, adapter, recovery_journal,
                                  deadline=time.monotonic() + 8,
                                  cancelled=lambda: 'receipt' in pending_sources)
            with self.assertRaises(sdk.ReadinessBlocked) as error:
                sdk.ensure_ready(context, req, operation)
            self.assertEqual('readiness_cancelled', error.exception.reason)
            self.assertIn('receipt', pending_sources)
            self.assertEqual(1, len(list(journal.glob('dispatch-*.json'))))
            with recovery_journal.locked(deadline=time.monotonic() + 8) as locked:
                dispatches = locked.pending_dispatches(observe(None, None))
                self.assertEqual(1, len(dispatches))
                expected_dispatch = {'action': 'wake_display', 'originalOperationId': operation, **pending}
                self.assertEqual(expected_dispatch, {key: dispatches[0][key] for key in expected_dispatch})
            if empty:
                backend.capabilities = frozenset()
                adapter = windows.WindowsAdapter('raw-qemu-windows', backend.target, backend.machine, backend)
            events = []
            read = sdk.Requirements(required, frozenset())
            def read_only():
                context = sdk.Context(backend.target, backend.machine, adapter, sdk.RecoveryJournal(journal),
                                      progress=events.append, deadline=time.monotonic() + 2)
                with self.assertRaises(sdk.ReadinessBlocked) as error:
                    sdk.ensure_ready(context, read, operation)
                self.assertEqual('recovery_not_permitted', error.exception.reason)
                self.assertEqual(1, len(list(journal.glob('dispatch-*.json'))))
            read_only()
            self.assertEqual([], events)
            self.assertEqual([], list(journal.glob('unsubmitted-*.json')))
            self.assertFalse((root / '.runtime/readiness-windows-original-fences').exists())
            if variant == 'before-hook':
                windows.original_fence = source.load('readiness_windows_original_fence')
            registry, artifacts, proof_digest = fixture_callback(root, windows, pending, operation, pending_sources['receipt'], setup, target_program)
            if variant == 'before-empty':
                # Give the old adapter the actual fixed backend hook to isolate
                # its effect-capability check. Only the class under test stays old.
                current = (ROOT / 'agent_tools/readiness_windows.py').read_bytes()
                cls = next(item for item in ast.parse(current).body if isinstance(item, ast.ClassDef) and item.name == 'WindowsBackend')
                hook = next(item for item in cls.body if isinstance(item, ast.FunctionDef) and item.name == 'observe_recovery')
                exec(compile(ast.Module(body=[hook], type_ignores=[]), '<real-fixed-backend-hook>', 'exec'), vars(windows))
                backend.observe_recovery = types.MethodType(windows.observe_recovery, backend)
                actual = backend.observe_recovery('wake_display', pending['recoveryId'], observe(None, None),
                                                  time.monotonic() + 2, 1, pending['dispatchDigest'])
                self.assertIs(type(actual), sdk.RecoveryUnsubmitted)
                self.assertEqual(proof_digest, actual.proof_sha256)
            if variant == 'before-parser':
                registered = json.loads(registry.read_bytes())
                with self.assertRaisesRegex(KeyError, 'provider'):
                    windows.original_fence._validate(lambda role: artifacts[role].read_bytes(), registered['pins'].__getitem__,
                        artifacts['stdout'].parent, backend, observe(None, None), pending, registered['nativeOperationId'])
            files = [registry, *artifacts.values()]
            before = {path: generation(path.lstat()) for path in files}
            read_only()
            self.assertEqual(before, {path: generation(path.lstat()) for path in files})
            # One final shared oracle identifies the original product failure.
            self.assertIn('recovery_proven_unsubmitted', events, 'missing_authoritative_retained_outcome')
            proofs = [json.loads(path.read_bytes()) for path in journal.glob('unsubmitted-*.json')]
            self.assertEqual([{'version': 2, **pending, 'proofSha256': proof_digest}], proofs)
            if empty:
                self.extra_refusals(windows, backend, adapter, observe(None, None), pending, root,
                                    operation, pending_sources['receipt'], setup, target_program, registry, artifacts)

    def extra_refusals(self, windows, backend, adapter, observed, pending, root, operation, staged, setup, program, registry, artifacts):
        identity, digest = pending['recoveryId'], pending['dispatchDigest']
        def observe(row=observed, action='wake_display', attempt=1, dispatch=digest):
            return adapter.observe_recovery(action, identity, row, time.monotonic() + 2, attempt, dispatch)
        for row in (replace(observed, target='unrelated'), replace(observed, machine=str(uuid4())), replace(observed, owned=False),
                    replace(observed, trusted=False), replace(observed, integrity=False), replace(observed, coordinator_host=True)):
            with self.assertRaises(windows.providers.ProviderError):
                observe(row)
        with self.assertRaises(windows.providers.ProviderError):
            observe(action='resume')
        with self.assertRaises(windows.providers.ProviderError):
            adapter.recover_attempt('wake_display', identity, observed, time.monotonic()+1, 1, digest)
        self.assertIsNone(observe(attempt=2))
        self.assertIsNone(observe(dispatch='f' * 64))
        self.assertIsNone(observe(replace(observed, boot='another-boot')))
        method = backend.observe_recovery
        backend.observe_recovery = lambda *args: {'arbitrary': 'proof'}
        try:
            with self.assertRaises(windows.providers.ProviderError):
                observe()
        finally:
            backend.observe_recovery = method
        original_secret = windows.SecretFile
        original_metadata = windows.managed_admission.credential_metadata
        credential_calls = []

        def unexpected_credential_read(*args):
            credential_calls.append(True)
            raise AssertionError('retained_observer_entered_credential_guard')

        windows.SecretFile = unexpected_credential_read
        windows.managed_admission.credential_metadata = unexpected_credential_read
        try:
            def check_credential_observer(path_field, pin_field, metadata_only):
                backend._credential_metadata_only = metadata_only
                setattr(backend, path_field, str(root / 'protected-secret-fixture'))
                setattr(backend, pin_field, ('owned-metadata',))
                try:
                    self.assertIsNone(observe())
                finally:
                    setattr(backend, path_field, None)
                    setattr(backend, pin_field, None)

            previous = compile(frozen('credential-observer.before.source'), '<exact-prior-credential-observer>', 'exec')
            exec(previous, vars(windows))
            backend.observe_recovery = types.MethodType(windows.observe_recovery, backend)
            try:
                with self.assertRaisesRegex(AssertionError, 'retained_observer_entered_credential_guard'):
                    check_credential_observer('credential_file', 'credential_pin', False)
                self.assertEqual([True], credential_calls)
            finally:
                backend.observe_recovery = method
                credential_calls.clear()
            check_credential_observer('credential_file', 'credential_pin', False)
            check_credential_observer('credential_file', 'credential_pin', True)
            check_credential_observer('login_credential', 'login_credential_pin', True)
            self.assertEqual([], credential_calls)
        finally:
            backend._credential_metadata_only = False
            windows.SecretFile = original_secret
            windows.managed_admission.credential_metadata = original_metadata
        # Authenticated envelope drift and semantically incorrect, re-pinned evidence.
        artifacts['stdout'].write_bytes(b'altered callback')
        self.assertIsNone(observe())
        registry.unlink()
        for kind in ('durability', 'native', 'actor', 'program', 'slot', 'source', 'boolean-attempt'):
            with self.subTest(kind=kind):
                registration, _, _ = fixture_callback(root, windows, pending, operation, staged, setup, program, alter=kind)
                try:
                    self.assertIsNone(observe())
                finally:
                    registration.unlink()

    def test_actual_before_sources_red_then_fixed_windows_sdk_green(self):
        for old, empty in (('before-hook', False), ('before-empty', True), ('before-parser', True)):
            with self.subTest(variant=old):
                with self.assertRaisesRegex(AssertionError, 'missing_authoritative_retained_outcome'):
                    self.exercise(old, empty=empty)
                self.exercise('fixed', empty=empty)
