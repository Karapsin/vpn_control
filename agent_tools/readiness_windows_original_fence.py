"""Pure Windows wake outcome from an explicitly registered direct fence."""
import ast
import base64
from contextlib import closing
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat
import time
from uuid import UUID, uuid5

from . import readiness_fixture_registry as registry
from .native_review_source_closure import _Held, _pairs

_EXECUTING_CODE = inspect.currentframe().f_code
_REGISTRY = '.runtime/readiness-windows-original-fences'
_EVIDENCE = {
    'stdout': ('host.stdout.private', 262144), 'stderr': ('host.stderr.private', 32768),
    'callback': ('callback.private.json', 4096), 'authorization': ('authorized-local-intent.private.json', 8192),
    'publication': ('exact-source-publication.private.json', 8192), 'submission': ('one-native-attempt-intent.private.json', 4096),
    'closure': ('source-closure.private.json', 4096), 'final': ('final.private.json', 4096),
}
_INPUTS = {'go': 8192, 'caller': 131072, 'configuration': 131072, 'program': 262144}
_HEX = re.compile('[0-9a-f]{64}')


def _need(ok):
    if not ok:
        raise ValueError('windows_original_fence_custody')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def _same(value, expected):
    return _canonical(value) == _canonical(expected)


def _object(raw):
    value = json.loads(raw, object_pairs_hook=_pairs)
    _need(type(value) is dict)
    return value


def _literal_inputs(program):
    names = {'EXPECTED', 'EXPECTED_FIVE', 'SPEC', 'SETUP', 'CONTEXT', 'FENCE_BINDING',
             'FENCE_OPERATION', 'OPERATION', 'RECOVERY_ID', 'ORIGINAL_STAGE', 'ORIGINAL_RECEIPT_GENERATION'}
    result = {}
    for row in ast.parse(program).body:
        if (isinstance(row, ast.Assign) and len(row.targets) == 1 and isinstance(row.targets[0], ast.Name)
                and row.targets[0].id in names):
            key = row.targets[0].id
            _need(key not in result)
            result[key] = ast.literal_eval(row.value)
    _need(set(result) == names)
    return result


def _bytes(row, limit):
    _need(type(row) is dict and set(row) == {'present', 'bytes', 'sha256', 'generation', 'rawBase64'}
          and row['present'] is True and type(row['bytes']) is int and 0 < row['bytes'] <= limit)
    generation = row['generation']
    _need(type(generation) is list and len(generation) == 9 and all(type(value) is int for value in generation)
          and stat.S_ISREG(generation[2]) and stat.S_IMODE(generation[2]) == 0o600 and generation[5:7] == [1, row['bytes']])
    raw = base64.b64decode(row['rawBase64'], validate=True)
    _need(len(raw) == row['bytes'] and _sha(raw) == row['sha256'])
    return raw


def _validate(read, pin, evidence, backend, observed, binding, native):
    go = _object(read('go')); config = _object(read('configuration')); program = read('program')
    source = go['sourceCommit']; correlation = go['originalCorrelationId']; fence_id = go['fenceOperationId']
    _need(re.fullmatch('[0-9a-f]{40}', source) and re.fullmatch('[0-9a-f]{32}', correlation)
          and str(UUID(fence_id)) == fence_id and str(UUID(go['originalOperationId'])) == go['originalOperationId'])
    binding = {'operationId': go['originalOperationId'], **binding}
    dispatch = {'version': 2, 'action': 'wake_display', 'target': backend.target, 'machine': backend.machine,
                'boot': observed.boot, 'account': observed.account, 'session': observed.session,
                'originalOperationId': binding['operationId'], 'recoveryId': binding['recoveryId'],
                'attempt': 1, 'previousProofSha256': None}
    _need(type(binding['attempt']) is int and binding['attempt'] == 1
          and binding['dispatchDigest'] == _sha(_canonical(dispatch)))
    stage_path = '/tmp/vpn-control-auto-' + correlation
    _need(_same(go, {'schema': 'root-original4753-automatic-fence-go/v1', 'callerSha256': _sha(read('caller')),
                 'configSha256': _sha(read('configuration')), 'hostProgramSha256': _sha(program),
                 'sourceCommit': source, 'machine': backend.machine, 'originalOperationId': binding['operationId'],
                 'nativeOperationId': native, 'fenceOperationId': fence_id, 'originalCorrelationId': correlation,
                 'recoveryId': binding['recoveryId'], 'attempt': binding['attempt'], 'dispatchDigest': binding['dispatchDigest'],
                 'oneMetadataClaim': True, 'maxTargetSubmissions': 1, 'executionSlot': stage_path + '/execution-intent.json',
                 'noWakeInputPowerCredentialOrReplay': True, 'custodyDirectory': str(evidence)}))
    _need(_same(_object(read('authorization')), {'rootGoSha256': pin('go')['sha256'], **go}))
    _need(config['state'] == 'OFFLINE_REVIEW_REQUIRES_EXACT_ROOT_GO'
          and config['program'] == {'path': str(backend.root / pin('program')['relativePath']), 'sha256': _sha(program)})
    publication = _object(read('publication'))
    matches = publication['exactMatchingAllowedRefs']
    _need(publication['exactSourceCommit'] == source and publication['arbitraryRefsOrAncestorAccepted'] is False
          and type(matches) is list and bool(matches) and set(matches) <= {'refs/heads/ci/' + source[:12], 'refs/heads/dev'}
          and all(publication['observedRefs'][ref] == source for ref in matches))
    submission = _object(read('submission'))
    _need(submission['sourceCommit'] == source and submission['hostProgramSha256'] == _sha(program)
          and type(submission['argvBytes']) is int and 0 < submission['argvBytes'] <= 60000
          and _HEX.fullmatch(submission['argvSha256']) and submission['stageFallback'] is False
          and submission['replayAllowed'] is False and re.fullmatch('[0-9a-f]{32}', submission['route']['correlationId'])
          and _HEX.fullmatch(submission['route']['receiptSha256']))
    closure = _object(read('closure'))
    _need(closure['allOwnedFdsClosed'] is True and closure['namespaceClosed'] is True
          and type(closure['count']) is int and closure['count'] > 0)
    callback = _object(read('callback')); final = _object(read('final')); output = read('stdout'); errors = read('stderr')
    custody = callback['rawCustody']['streams']
    _need(callback['processReaped'] is True and type(callback['returnCode']) is int and callback['returnCode'] == 0
          and callback['overflow'] is False and type(callback['childPid']) is int and callback['childPid'] > 0
          and callback['streams'] == {'stdout': len(output), 'stderr': 0} and errors == b'')
    for key, raw in (('stdout', output), ('stderr', errors)):
        _need(custody[key] == {'bytes': len(raw), 'sha256': _sha(raw), 'generation': pin(key)['generation']})
    _need(final == {'state': 'DIRECT_FENCE_PROVED', 'callbackSha256': _sha(output), 'sourceCommit': source,
                    'rootGoSha256': pin('go')['sha256'], 'originalJournalChanged': False,
                    'wakeSubmitted': False, 'replayAllowed': False})
    original = _literal_inputs(program); expected = original['EXPECTED']; session = expected['sessionFacts']
    display = backend.last_facts
    _need(type(display) is dict and observed.target == backend.target and observed.machine == backend.machine
          and observed.boot == session['boot'] and observed.account == session['tokenSid'] == backend.expected_sid
          and observed.session == str(session['session']['SessionId']) + ':' + str(session['session']['Logon'])
          and backend.binding['spec'] == original['SPEC'] and backend.binding['setup'] == original['SETUP']
          and backend.binding['context']['hostBootId'] == original['CONTEXT']['hostBootId'] == display['hostBoot']
          and expected['actor'] == display['actor'] and expected['controlConnection'] == display['controlConnection'])
    five = original['EXPECTED_FIVE']
    _need(type(five) is list and len(five) == len({row['pid'] for row in five}) == 5
          and any((row['pid'], row['startTicks'], row['commandSha256']) == (
                  expected['actor']['pid'], expected['actor']['startTicks'], expected['actor']['commandSha256']) for row in five)
          and _same(original['FENCE_BINDING'], binding) and original['FENCE_OPERATION'] == fence_id
          and original['OPERATION'] == native and original['RECOVERY_ID'] == binding['recoveryId'])
    host = _object(output); snapshot = config['hostRecords']; stage = original['ORIGINAL_STAGE']
    _need(host['kind'] == 'original-wake-automatic-fence' and host['state'] == 'fenced' and host['guardsClosed'] is True
          and host['noInputPowerCapture'] is True and host['replayAllowed'] is False and host['errors'] == []
          and host['originalOperationId'] == native and host['recoveryId'] == binding['recoveryId']
          and host['fenceOperationId'] == fence_id and expected['provider'] == backend.provider and host['machine'] == backend.machine
          and host['hostBoot'] == snapshot['hostBoot'] == display['hostBoot'] and host['stageDirectoryPresent'] is True
          and stage['correlationId'] == correlation and stage['directory'] == stage_path)
    records = host['records']; native_prefix = 'readiness-' + native + '-wake-admission'
    native_files = ['readiness-recovery-' + binding['recoveryId'] + suffix for suffix in ('.intent.json', '.result.json')]
    native_files += [native_prefix + suffix for suffix in ('.intent.json', '.ack.json', '.terminal.json', '.observed-terminal.json', '.closed.json')]
    _need({key for key in records if key.startswith('host/')} == {'host/' + name for name in native_files}
          and all(records['host/' + name] == {'present': False} for name in native_files))
    staged = records['automatic/receipt.json']; target = records['automatic/program.source']
    _need(_bytes(staged, 16384) == _canonical(stage) and staged['generation'] == original['ORIGINAL_RECEIPT_GENERATION']
          and len(_bytes(target, 196608)) == stage['programBytes'] and target['generation'] == stage['generation']
          and target['sha256'] == stage['programSha256'])
    identity = stage['directoryIdentity']
    _need(type(identity) is list and len(identity) == 5 and all(type(field) is int for field in identity)
          and stat.S_ISDIR(identity[2]) and stat.S_IMODE(identity[2]) == 0o700
          and identity[3] == stage['identity']['uid'] == staged['generation'][3] == target['generation'][3]
          and identity[0] == staged['generation'][0] == target['generation'][0])
    for name, row in (('receipt.json', staged), ('program.source', target)):
        _need(snapshot['originalStage'][name] == {key: row[key] for key in ('bytes', 'generation', 'sha256')})
    record = {'schemaVersion': 1, 'kind': 'automatic_original_execution_cancelled', 'originalCorrelationId': correlation,
              'originalProgramSha256': target['sha256'], 'originalStageReceiptSha256': staged['sha256'],
              'binding': binding, 'replayAllowed': False}
    slot = records['automatic/execution-intent.json']
    _need(_bytes(slot, 16384) == _canonical(record)
          and slot['generation'][0] == target['generation'][0] and slot['generation'][1] != target['generation'][1]
          and slot['generation'][3] == target['generation'][3])
    _need(host['fence'] == {'state': 'FENCED', 'record': record, 'recordSha256': slot['sha256'],
                           'slotGeneration': slot['generation'], 'stageReceiptGeneration': staged['generation'],
                           'stageReceiptSha256': staged['sha256'], 'durableFileAndDirectory': True})
    return _sha(output)


def observe(backend, observed, deadline, recovery_id, attempt, dispatch_digest):
    """Read one registered dispatch. Missing, changed or malformed proof stays unknown."""
    try:
        _need(backend.provider == 'raw-qemu-windows' and time.monotonic() < deadline)
        native = str(uuid5(UUID(backend.machine), recovery_id))
        registration = backend.root / _REGISTRY / native / f'{attempt}.json'
        value, initial = registry._json(registration)
        names = set(_EVIDENCE) | set(_INPUTS)
        binding = {'recoveryId': recovery_id, 'attempt': attempt, 'dispatchDigest': dispatch_digest}
        _need(set(value) == {'schemaVersion', 'kind', 'binding', 'nativeOperationId', 'pins'}
              and type(value['schemaVersion']) is int and value['schemaVersion'] == 1
              and value['kind'] == 'windows-direct-original-fence-registration' and _same(value['binding'], binding)
              and value['nativeOperationId'] == native and set(value['pins']) == names)
        with closing(_Held()) as held:
            held.read(str(registration), initial['sha256'], tuple(initial['generation']), max_bytes=16384)
            info = os.fstat(held.parents[str(registration.parent)][0]); parent = os.fstat(held.parents[str(registration.parent.parent)][0])
            _need(all(item.st_uid == os.geteuid() and stat.S_IMODE(item.st_mode) == 0o700 for item in (info, parent)))

            def path(role):
                row = value['pins'][role]; relative = row['relativePath']; name = Path(relative)
                _need(set(row) == {'relativePath', 'sha256', 'generation'} and type(relative) is str
                      and name.parts[0] == '.runtime' and '..' not in name.parts and name.as_posix() == relative)
                return backend.root / name

            evidence = path('stdout').parent
            def read(role):
                row = value['pins'][role]; file = path(role)
                if role in _EVIDENCE:
                    name, limit = _EVIDENCE[role]; _need(file == evidence / name)
                else:
                    limit = _INPUTS[role]
                raw = held.read(str(file), row['sha256'], tuple(row['generation']), max_bytes=limit)
                _need(stat.S_IMODE(row['generation'][2]) == 0o600)
                return raw

            proof = _validate(read, value['pins'].__getitem__, evidence, backend, observed, binding, native)
            custody = _object(read('callback'))['rawCustody']['directoryIdentity']
            _need(list(held.parents[str(evidence)][1]) == custody)
            held.finish()
            _need(time.monotonic() < deadline)
            held.final_identity_pass()
            return proof
    except (AttributeError, KeyError, OSError, TypeError, ValueError, IndexError, SyntaxError, RecursionError):
        return None
