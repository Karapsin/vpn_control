"""Routine actual caller journal-scope RED and GREEN over owned POSIX transport."""
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent / 'fixtures/ordinary_wake_journal_scope'
ROOT = Path(__file__).resolve().parents[2]
SDK_NAMES = ('readiness.py', 'private_inventory_lock.py', 'native_review_source_closure.py', 'source_module_loader.py')
PROVENANCE_PIN = (1204, '680aa356bd67823e64cc2af343dd9720d113286079a6405f7eab6cc7d409468c')
FILE_PINS = {
    'caller-config.before.json': {'role': 'operation-scoped-pattern', 'bytes': 186,
        'sha256': '0cc9bb1df7d89c7a89b599043d5fce5e368cc45f839a7803fa3b1bd4708153d1'},
    'caller-config.fixed-pattern.json': {'role': 'persistent-target-pattern', 'bytes': 396,
        'sha256': 'bcd98c47e23a6f938ec4f385d17fcc98941650f833144bf93fe7f53f36093c9a'},
    'intent_peer.source': {'role': 'owned-transport-and-sdk-consumer', 'bytes': 11770,
        'sha256': '60c925c1317692fb79090c3449a572326f81f016e419cfd679c6d3a9acd87b16'},
}
PATTERNS = {'per-operation': 'caller-config.before.json', 'persistent-target': 'caller-config.fixed-pattern.json'}
_CHILD = r'''
import base64, hashlib, json, sys
from pathlib import Path
path, variant, out, root, pins = sys.argv[1:]
if Path(path).resolve().parents[4] != Path(root).resolve():
    raise ValueError('fixture_checkout_root')
sdk = {'readiness.py', 'private_inventory_lock.py', 'native_review_source_closure.py', 'source_module_loader.py'}
pins = json.loads(pins)
selected = {'per-operation': 'caller-config.before.json', 'persistent-target': 'caller-config.fixed-pattern.json'}[variant]
encoded = sys.stdin.buffer.read(1048577)
if len(encoded) > 1048576:
    raise ValueError('fixture_envelope_bound')
payload = json.loads(encoded)
if set(payload) != {'intent_peer.source', selected} | sdk or set(payload) != set(pins):
    raise ValueError('fixture_envelope_roles')
raw = {}
for name, value in payload.items():
    data = base64.b64decode(value, validate=True)
    if len(data) != pins[name]['bytes'] or hashlib.sha256(data).hexdigest() != pins[name]['sha256']:
        raise ValueError('fixture_payload_identity')
    raw[name] = data
sys.argv = [path, '--variant', variant, '--evidence', out]
exec(compile(raw['intent_peer.source'], path, 'exec', dont_inherit=True),
     {'__file__': path, '__name__': '__main__', 'VERIFIED_PATTERN_RAW': raw[selected],
      'VERIFIED_SDK': {name: raw[name] for name in sorted(sdk)}})
'''


def pinned_bytes(path, length, digest):
    with path.open('rb') as stream:
        raw = stream.read(length + 1)
    if len(raw) != length or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('journal_fixture_identity:' + path.name)
    return raw


def checked_inputs():
    provenance = json.loads(pinned_bytes(HERE / 'provenance.json', *PROVENANCE_PIN))
    expected_fields = {'schemaVersion', 'kind', 'sourceCommit', 'sourceBeforeWholePrivateCustody', 'projection',
                       'nativeFailureClaimed', 'files'}
    if (set(provenance) != expected_fields or type(provenance['schemaVersion']) is not int
            or provenance['schemaVersion'] != 1 or provenance['kind'] != 'ordinary-wake-journal-public-causal-fixtures'
            or provenance['sourceCommit'] != 'b6122f4e5a1bdb4fdad2824db22493b4c7bab08e'
            or provenance['nativeFailureClaimed'] is not False or provenance['files'] != FILE_PINS
            or provenance['sourceBeforeWholePrivateCustody'] != {
                'callerSha256': 'd815361675af7004c417e31d4ae3b6e646c7f883a6885d6e61e9f2e2f8664f9b',
                'configSha256': '956389327d5a11d20358e774519d65a215e893a48ef39d3932fa19448d9f6195'}):
        raise ValueError('journal_fixture_provenance')
    return {name: pinned_bytes(HERE / name, pin['bytes'], pin['sha256']) for name, pin in FILE_PINS.items()}


def generation(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def capture_sdk_sources():
    with ExitStack() as held:
        raw = {}
        files = []
        for name in SDK_NAMES:
            path = ROOT / 'agent_tools' / name
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            held.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 131072:
                raise ValueError('journal_sdk_source_shape:' + name)
            raw[name] = os.pread(fd, info.st_size + 1, 0)
            if len(raw[name]) != info.st_size:
                raise ValueError('journal_sdk_source_bound:' + name)
            files.append((path, fd, generation(info)))
        for path, fd, expected in files:
            if generation(os.fstat(fd)) != expected or generation(path.lstat()) != expected:
                raise ValueError('journal_sdk_source_changed:' + path.name)
        return raw


def run_child(variant, out, raw, sdk):
    roles = ('intent_peer.source', PATTERNS[variant])
    payload = {**sdk, **{name: raw[name] for name in roles}}
    envelope = {name: base64.b64encode(value).decode() for name, value in payload.items()}
    pins = {name: FILE_PINS[name] for name in roles}
    pins.update({name: {'bytes': len(value), 'sha256': hashlib.sha256(value).hexdigest()} for name, value in sdk.items()})
    command = [sys.executable, '-I', '-B', '-u', '-c', _CHILD, str(HERE / 'intent_peer.source'),
               variant, str(out), str(ROOT), json.dumps(pins)]
    return subprocess.run(command, input=json.dumps(envelope).encode(), capture_output=True, timeout=20)


@unittest.skipUnless(os.name == 'posix' and hasattr(socket, 'AF_UNIX'), 'Owned POSIX Unix socket and journal custody')
class OrdinaryWakeJournalScopeTests(unittest.TestCase):
    def test_authentic_per_operation_scope_red_persistent_target_history_green(self):
        raw = checked_inputs()
        sdk = capture_sdk_sources()
        before, fixed = (json.loads(raw[PATTERNS[name]]) for name in ('per-operation', 'persistent-target'))
        self.assertEqual(before['wakeJournalPath'], fixed['wakeJournalPath'])
        self.assertEqual(before['operations'], fixed['operations'])
        self.assertIs(fixed['noJournalCopyImportReset'], True)
        with tempfile.TemporaryDirectory(dir=Path('/tmp').resolve(), prefix='routine-journal-scope-') as directory:
            outcomes = {}
            for variant, label, rc, counts in (('per-operation', 'RED', 1, (2, 2, 0, 0)),
                    ('persistent-target', 'GREEN', 0, (2, 0, 0, 0))):
                out = Path(directory) / label
                result = run_child(variant, out, raw, sdk)
                log = result.stderr.decode(errors='replace')
                self.assertEqual(rc, result.returncode, log)
                receipt = json.loads((out / 'result.json').read_bytes())
                self.assertEqual(counts, tuple(receipt[key] for key in ('testsRun', 'failures', 'errors', 'skipped')), log)
                if label == 'RED':
                    self.assertIn('completed_history_reset_collision', log)
                    self.assertIn('unknown_history_replayed', log)
                cases = {key: json.loads((out / (key + '.json')).read_bytes())
                         for key in ('completed-history', 'pending')}
                outcomes[label] = cases
                for record in cases.values():
                    self.assertTrue(all(record[key] for key in ('peerThreadClosed', 'peerSocketClosed',
                                    'sourceSessionClosed', 'nativeDirectoryFdClosed', 'realClock')))
                    self.assertFalse(record['remainingOwnedSourceFds'] or record['remainingSourceNamespaceModules'])
                    self.assertIs(record['mockedOutcome'], False)
                pending = cases['pending']; transport = pending['transport']
                self.assertEqual(pending['created'], transport['shutdownAfterIntent'])
                self.assertEqual(1, len(transport['eofRequests']))
                self.assertEqual([{'error': 'JSONDecodeError', 'bytes': 0, 'request': transport['eofRequests'][0]}],
                                 transport['decodeFailures'])
            old, new = outcomes['RED'], outcomes['GREEN']
            self.assertEqual(1, len(old['completed-history']['collisions']))
            self.assertEqual(['ready', 'recovery_outcome_unknown'], old['completed-history']['outcomes'])
            self.assertEqual(2, len(new['completed-history']['created']))
            self.assertEqual([], new['completed-history']['collisions'])
            self.assertEqual(2, len(old['pending']['attempts']))
            self.assertEqual(1, len(new['pending']['attempts']))
            self.assertEqual(old['pending']['sdkSha256'], new['pending']['sdkSha256'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
