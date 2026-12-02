"""Local real-process callback custody and paired preservation of the V2 defect."""
import base64
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent / 'fixtures/windows_original_fence'

PRESERVED_SHA256 = {
    'receipt-parser.before.source': 'a2f70f3ad8b112db56be7ee7b87e0fb15c7f07f0f7b38dd09bd4f6c10e606bbe',
    'credential-observer.before.source': 'eae794bbf6a098ba60f305c7e97869ed7c593f837fe2bc551614ca635b5c1442',
    'callback-before.source': '8927a274fe4a98b70419452e15eab82672784f5d7de7053863eb02c4d5b6c219',
    'callback-fixed.source': 'd5c7ff050cebd9de8e596a10f2bc4651388b37ea3414514e011262b60c94c67e',
    'fence-before.source': 'a904f26c6e03e8e1b68c53fecbe2438cb662bacba1f6c4cc413b37a5cf2341b2',
    'fence-fixed.source': 'b77deb5e0234a5efd37581b672a232a72c3a16dff89ae4aa8eb2425520d84746',
    'readiness_windows.before.source': 'c4a09dab2f22f8b7945ff4988541967b1833267fbdbb0a886eba1f9bf120cd72',
}


def frozen(namespace):
    path = HERE / namespace
    raw = path.read_bytes()
    provenance = json.loads((HERE / 'provenance.json').read_bytes())
    if not hashlib.sha256(raw).hexdigest() == provenance[namespace]['sha256'] == PRESERVED_SHA256[namespace]:
        raise ValueError('fence_beforeimage_changed')
    return raw


def load_fixture(name):
    path = HERE / name
    module = types.ModuleType(path.stem)
    module.__file__ = str(path)
    exec(compile(frozen(name), str(path), 'exec', dont_inherit=True), vars(module))
    return module


CALL = None
BEFORE = None


def project(out, receipt, captures):
    return CALL.project(out, receipt, captures)


class OwnedProcess:
    def __init__(self):
        self.launches = []

    @staticmethod
    def _submission_budget(argv, timeout):
        return nullcontext()

    @staticmethod
    def _remaining_timeout(timeout):
        return timeout

    def popen_ssh(self, argv, *, prelaunch_fallback, **kwargs):
        assert prelaunch_fallback is False
        child = subprocess.Popen(argv, **kwargs)
        self.launches.append(child)
        return child


def receipt_row(raw, generation):
    return {'present': True, 'rawBase64': base64.b64encode(raw).decode(), 'bytes': len(raw),
            'sha256': CALL.sha(raw), 'generation': generation}


def representative_local_callback():
    """Inert local test fixture for the real parser, with no actual native proof."""
    stage_receipt = receipt_row(b'local stage receipt fixture', [1, 11])
    program = receipt_row(b'local program fixture', [1, 12])
    record = {'schemaVersion': 1, 'kind': 'automatic_original_execution_cancelled',
              'originalCorrelationId': CALL.CORRELATION, 'replayAllowed': False,
              'originalProgramSha256': program['sha256'], 'originalStageReceiptSha256': stage_receipt['sha256'],
              'binding': {'operationId': CALL.OPERATION, 'recoveryId': CALL.RECOVERY,
                          'attempt': 1, 'dispatchDigest': CALL.DISPATCH}}
    slot = receipt_row(CALL.encoded(record), [1, 13])
    records = {'automatic/receipt.json': stage_receipt, 'automatic/program.source': program,
               'automatic/execution-intent.json': slot,
               **{'host/owned-absent-' + str(idx): {'present': False} for idx in range(7)}}
    pins = {'hostBoot': 'owned-local-fake-boot', 'originalStage': {
            'receipt.json': {key: stage_receipt[key] for key in ('bytes', 'sha256', 'generation')},
            'program.source': {key: program[key] for key in ('bytes', 'sha256', 'generation')}}}
    callback = {'kind': 'original-wake-automatic-fence', 'originalOperationId': CALL.NATIVE,
                'fenceOperationId': CALL.FENCE_OPERATION, 'recoveryId': CALL.RECOVERY, 'machine': CALL.MACHINE,
                'hostBoot': pins['hostBoot'], 'replayAllowed': False, 'state': 'fenced', 'guardsClosed': True,
                'errors': [], 'stageDirectoryPresent': True, 'records': records,
                'fence': {'state': 'FENCED', 'durableFileAndDirectory': True,
                          'stageReceiptGeneration': stage_receipt['generation'], 'slotGeneration': slot['generation'],
                          'recordSha256': slot['sha256'], 'record': record}}
    return CALL.encoded(callback), CALL.encoded({**callback, 'state': 'hold'}), pins


class _CallbackChecks:
    @contextmanager
    def run_callback(self, source, deadline, error=None):
        with tempfile.TemporaryDirectory(prefix='fence-review-offline-') as temporary:
            out = Path(temporary)
            transport = OwnedProcess()
            args = [sys.executable, '-I', '-B', '-c', source]
            before_fds = set(os.listdir('/dev/fd'))
            captured = None
            returned = None
            if error is None:
                returned = CALL.collect_one(transport, args, out, deadline)
                if not BEFORE:
                    returned, captured = returned
            else:
                with self.assertRaisesRegex(ValueError, error):
                    CALL.collect_one(transport, args, out, deadline)
            self.assertEqual(1, len(transport.launches))
            child = transport.launches[0]
            self.assertIsNotNone(child.poll())
            self.assertTrue(child.stdout.closed)
            self.assertTrue(child.stderr.closed)
            receipt = json.loads((out / 'callback.private.json').read_bytes())
            if returned is not None:
                self.assertEqual(returned, receipt)
            self.assertTrue(receipt['processReaped'])
            self.assertEqual(before_fds, set(os.listdir('/dev/fd')))
            if not BEFORE:
                expected = receipt['rawCustody']['streams']
                for key, name in (('stdout', 'host.stdout.private'), ('stderr', 'host.stderr.private')):
                    physical = out / name
                    actual = physical.read_bytes()
                    self.assertEqual(expected[key]['sha256'], CALL.sha(actual))
                    self.assertEqual(expected[key]['bytes'], len(actual))
                    self.assertEqual(expected[key]['generation'], list(CALL.generation(physical.lstat())))
            yield out, receipt, captured
            self.assertEqual(before_fds, set(os.listdir('/dev/fd')))

    def test_raw_before_callback(self):
        source = 'import sys; print("owned stdout"); print("owned stderr", file=sys.stderr)'
        with self.run_callback(source, 3) as (out, receipt, captured):
            stdout = project(out, receipt, captured)
            stderr = (out / 'host.stderr.private').read_bytes()
            self.assertEqual(0, receipt['returnCode'])
            self.assertEqual(b'owned stdout\n', stdout)
            self.assertEqual(b'owned stderr\n', stderr)
            self.assertEqual({'stdout': len(stdout), 'stderr': len(stderr)}, receipt['streams'])
            if not BEFORE:
                self.assertIs(stdout, captured['stdout'])

    def test_output_overflow_is_retained_bounded_and_closed(self):
        with self.run_callback('import sys; print("b"*300000); sys.stdout.flush()', 3,
                               error='original_fence_callback_overflow') as (out, receipt, captured):
            self.assertTrue(receipt['overflow'])
            self.assertEqual(CALL.STDOUT_LIMIT, (out / 'host.stdout.private').stat().st_size)
            self.assertEqual(b'', (out / 'host.stderr.private').read_bytes())

    def test_deadline_is_retained_and_closed(self):
        source = 'import time; print("owned pending", flush=True); time.sleep(5)'
        with self.run_callback(source, 0.5, error='original_fence_callback_deadline') as (out, receipt, captured):
            self.assertIsNone(receipt['returnCode'])
            self.assertEqual(b'owned pending\n', (out / 'host.stdout.private').read_bytes())
            self.assertEqual(b'', (out / 'host.stderr.private').read_bytes())

    def test_nonzero_callback_preserves_terminal_streams_and_status(self):
        command = 'import sys; print("owned reply"); print("owned error", file=sys.stderr); sys.exit(3)'
        with self.run_callback(command, 3) as (out, receipt, captured):
            self.assertEqual(3, receipt['returnCode'])
            self.assertEqual(b'owned reply\n', project(out, receipt, captured))
            self.assertEqual(b'owned error\n', (out / 'host.stderr.private').read_bytes())

    def test_positive_and_hold_callbacks_keep_the_pipe_outcome(self):
        positive, hold, pins = representative_local_callback()
        for emitted, expected_fence in ((positive, True), (hold, False)):
            source = f'import sys; sys.stdout.buffer.write({emitted!r})'
            with self.run_callback(source, 3) as (out, receipt, captured):
                raw = project(out, receipt, captured)
                self.assertEqual(emitted, raw)
                self.assertEqual(expected_fence, CALL.verify_callback(raw, pins) is not None)

    def malicious_path(self, mutate):
        forged, hold, pins = representative_local_callback()
        source = f'import sys; sys.stdout.buffer.write({hold!r})'
        with self.run_callback(source, 3) as (out, receipt, captured):
            self.assertIsNone(CALL.verify_callback(project(out, receipt, captured), pins))
            mutate(out / 'host.stdout.private', forged)
            try:
                actual = CALL.verify_callback(project(out, receipt, captured), pins)
            except (OSError, ValueError):
                return
            self.assertIsNone(actual, 'replacement_callback_published_as_positive')

    def test_path_swap_cannot_forge_fence(self):
        def replace(path, forged):
            alternate = path.with_name('alternate')
            alternate.write_bytes(forged)
            alternate.chmod(0o600)
            os.replace(alternate, path)
        self.malicious_path(replace)

    def test_in_place_same_size_modification_cannot_forge_fence(self):
        def replace(path, forged):
            # Shorten one unused host record name to offset the state-length delta.
            size = path.stat().st_size
            forged = forged.replace(b'owned-absent-0', b'owned-absent', 1)
            self.assertEqual(size, len(forged))
            path.write_bytes(forged)
        self.malicious_path(replace)

    def test_symlink_cannot_forge_fence(self):
        def replace(path, forged):
            alternate = path.with_name('alternate')
            alternate.write_bytes(forged)
            path.unlink()
            path.symlink_to(alternate)
        self.malicious_path(replace)

    def test_oversize_after_capture_cannot_forge_fence(self):
        def replace(path, forged):
            path.write_bytes(forged + b' ' * CALL.STDOUT_LIMIT)
        self.malicious_path(replace)


class CallbackCustodyRoutine(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', 'POSIX no-follow stream inode and FD custody')
    def test_actual_v2_unsafe_projection_red_then_v3_green(self):
        global CALL, BEFORE
        names = sorted(name for name in vars(_CallbackChecks) if name.startswith('test_'))
        cases = type('CallbackCases', (_CallbackChecks, unittest.TestCase), {})
        try:
            for BEFORE, fixture in ((True, 'callback-before.source'), (False, 'callback-fixed.source')):
                CALL = load_fixture(fixture)
                result = unittest.TestResult()
                unittest.TestSuite(cases(name) for name in names).run(result)
                self.assertEqual(len(names), result.testsRun)
                self.assertEqual([], result.errors)
                self.assertEqual([], result.skipped)
                if BEFORE:
                    failed = {test._testMethodName: trace for test, trace in result.failures}
                    self.assertEqual({'test_in_place_same_size_modification_cannot_forge_fence',
                                      'test_oversize_after_capture_cannot_forge_fence',
                                      'test_path_swap_cannot_forge_fence', 'test_symlink_cannot_forge_fence'}, set(failed))
                    self.assertTrue(all('replacement_callback_published_as_positive' in trace for trace in failed.values()))
                else:
                    self.assertEqual([], result.failures)
        finally:
            CALL = None
            BEFORE = None
