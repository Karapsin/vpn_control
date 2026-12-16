"""Fixed SYSTEM evidence for the seed TUN retired by a later Find Best.

The seed's native handles remain held from ready until they signal. A terminal
record asserts original actor absence only; the ordinary row must separately
join it to its second public operation. It never asserts an explicit OFF.
"""
from __future__ import annotations
import hashlib
import ctypes
from ctypes import wintypes as W
import re
from pathlib import Path, PureWindowsPath

NATIVE_SHA = 'f7cbf95f69ecb67394468faf63bed92aea685074afe56bfb07cdfb0c66192707'
PREFIX = 'tun-seed-evidence-'


def require(value, reason):
    if not value:
        raise ValueError(reason)


def validate(request, receipts, native):
    fields = {'schemaVersion', 'ordinaryTaskOperationId', 'sourceSha',
              'collectorSourceSha256', 'context', 'nativeRequest'}
    require(type(request) is dict and set(request) == fields
            and type(request['schemaVersion']) is int and request['schemaVersion'] == 1,
            'tun-seed-request-schema')
    receipts.canonical_uuid(request['ordinaryTaskOperationId'])
    require(type(request['sourceSha']) is str and re.fullmatch('[a-f0-9]{40}', request['sourceSha'])
            and type(request['collectorSourceSha256']) is str
            and re.fullmatch('[a-f0-9]{64}', request['collectorSourceSha256']),
            'tun-seed-source-identity')
    original = native.validate(request['nativeRequest'], receipts)
    require(original['ordinaryTaskOperationId'] == request['ordinaryTaskOperationId']
            and original['sourceSha'] == request['sourceSha']
            and original['context'] == request['context']
            and original['collectorSourceSha256'] == NATIVE_SHA,
            'tun-seed-native-binding')
    return request


def source_guard(owner, request, native):
    owner.guard()
    key = str(Path(__file__)).casefold()
    require(key in owner.by_path
            and owner.by_path[key].record['sha256'] == request['collectorSourceSha256'],
            'tun-seed-current-source')
    # The unchanged native producer verifies SYSTEM, boot, and its own distinct
    # held source before any actor observation.
    native.source_guard(owner, request['nativeRequest'])


class SeedCustody:
    def __init__(self, request, owner, receipts, observer, native):
        self.request = validate(request, receipts, native)
        self.owner, self.receipts, self.observer, self.native = owner, receipts, observer, native
        self.original = None
        self.closed = False
        self.retired = None
        self.publish_attempted = set()
        if not hasattr(owner, 'tun_seed_custodies'):
            owner.tun_seed_custodies = []
        owner.tun_seed_custodies.append(self)
        source_guard(owner, self.request, native)
        self.original = native.collect_ready(request['nativeRequest'], owner, receipts, observer)
        self.ready = {'schemaVersion': 1, 'stage': 'seed-ready',
                      'ordinaryTaskOperationId': request['ordinaryTaskOperationId'],
                      'sourceSha': request['sourceSha'],
                      'collectorSourceSha256': request['collectorSourceSha256'],
                      'native': self.original.ready}

    @property
    def handles(self):
        return self.original.handles

    def current_live(self):
        require(not self.closed, 'tun-seed-custody-closed')
        source_guard(self.owner, self.request, self.native)
        self.original.current_live()

    def after_replacement(self):
        """Read original held actor exits; no signal, command, or OFF claim."""
        require(not self.closed and self.original is not None
                and self.original.ready is not None and self.retired is None,
                'tun-seed-original-ready-required')
        source_guard(self.owner, self.request, self.native)
        rows = []
        for role, expected, process in self.handles:
            if role in {'helperActor', 'runtimeActor'}:
                times = process.times()
                require(times['creationFileTime'] == expected['creationFileTime']
                        and process.wait() == 0
                        and type(times.get('exitFileTime')) is int
                        and times['exitFileTime'] > times['creationFileTime'],
                        'tun-seed-original-actor-not-terminal')
                rows.append({'role': role, 'pid': expected['pid'],
                             'creationFileTime': expected['creationFileTime'],
                             'originalHandleSignaled': True, 'times': times})
            else:
                self.observer.require_identity(process.describe(), expected)
                require(process.wait() == 258, 'tun-seed-ordinary-owner-not-live')
        require(len(rows) == 2 and {r['role'] for r in rows} == {'helperActor', 'runtimeActor'},
                'tun-seed-exact-two-original-actors')
        value = {'schemaVersion': 1, 'stage': 'seed-retired',
                 'ordinaryTaskOperationId': self.request['ordinaryTaskOperationId'],
                 'sourceSha': self.request['sourceSha'],
                 'collectorSourceSha256': self.request['collectorSourceSha256'],
                 'nativeIdentity': self.original.identity('ready'),
                 'originalProcesses': rows, 'readOnly': True,
                 'replacementOperationJoinStillRequired': True,
                 'explicitOffProven': False}
        self.retired = value
        first_error = None
        for _, _, process in reversed(self.handles):
            try:
                process.__exit__(None, None, None)
            except BaseException as error:
                if first_error is None:
                    first_error = error
        if first_error is not None:
            raise first_error
        self.original.closed = True
        self.closed = True
        value['terminalAudit'] = (self.original.audit.finish()
                                  if self.original.audit is not None else None)
        source_guard(self.owner, self.request, self.native)
        value['complete'] = True
        return value


def collect_ready(request, owner, receipts, observer, native):
    return SeedCustody(request, owner, receipts, observer, native)


def publish(custody, stage):
    require(stage in {'seed-ready', 'seed-retired'}
            and custody in custody.owner.tun_seed_custodies,
            'tun-seed-finite-publication')
    source_guard(custody.owner, custody.request, custody.native)
    require(stage not in custody.publish_attempted, 'tun-seed-publication-consumed')
    custody.publish_attempted.add(stage)
    custody.owner.event('tun-seed-publication-intent', {
        'stage': stage, 'ordinaryTaskOperationId': custody.request['ordinaryTaskOperationId'],
        'productOperationId': custody.request['nativeRequest']['productOperationId'],
        'replayAllowed': False})
    if stage == 'seed-ready':
        custody.current_live()
        value = custody.ready
    else:
        value = custody.after_replacement()
    root = str(custody.receipts.canonical_path(custody.request['context']['programData'])
               / (PREFIX + custody.request['ordinaryTaskOperationId']))
    return publish_machine_record(custody.owner, custody.receipts, root, stage, value)


def publish_machine_record(owner, receipts, root, stage, value):
    """Only this seed operation's create-only machine-protected files."""
    # Reuse the exact native writer implementation with only a separately fixed
    # destination/stage predicate; no caller chooses its namespace or ACL.
    require(stage in {'seed-ready', 'seed-retired'}
            and PureWindowsPath(root).name == PREFIX + value['ordinaryTaskOperationId'],
            'tun-seed-fixed-machine-destination')
    return _write_machine_record(owner, receipts, root, stage, value)


def _write_machine_record(owner, receipts, root, stage, value):
    """Create only this operation's machine evidence directory and phase file."""
    require(stage in {"seed-ready", "seed-retired"} and PureWindowsPath(root).name == PREFIX + value["ordinaryTaskOperationId"],
            "one-fixed-machine-evidence-destination")
    native = owner.native
    require(native.token()["sid"] == "S-1-5-18", "machine-evidence-system-writer")
    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", W.DWORD), ("descriptor", W.LPVOID), ("inherit", W.BOOL)]
    convert = native.a.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes, convert.restype = (W.LPCWSTR, W.DWORD, ctypes.POINTER(W.LPVOID), ctypes.POINTER(W.DWORD)), W.BOOL
    descriptor = W.LPVOID()
    require(convert("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",
                    1, ctypes.byref(descriptor), None), "machine-directory-security-descriptor")
    create_dir = native.k.CreateDirectoryW
    create_dir.argtypes, create_dir.restype = (W.LPCWSTR, ctypes.POINTER(SecurityAttributes)), W.BOOL
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        if not create_dir(root, ctypes.byref(attributes)):
            require(ctypes.get_last_error() == 183, "machine-evidence-directory-create")
    finally:
        native.k.LocalFree(descriptor)
    directory = receipts.FileObservation(owner, root, directory=True)
    try:
        receipts.machine_security(directory.opening["security"], True)
        descriptor = W.LPVOID()
        require(convert("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)",
                        1, ctypes.byref(descriptor), None), "machine-file-security-descriptor")
        try:
            attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            path = str(PureWindowsPath(root) / (stage + ".json"))
            handle = native.k.CreateFileW(path, 0xC0020000, 0, ctypes.byref(attributes), 1, 0x02200000, None)
            require(handle != ctypes.c_void_p(-1).value, "machine-phase-evidence-create-only")
        finally:
            native.k.LocalFree(descriptor)
        try:
            raw = receipts.encoded(value)
            require(len(raw) <= 256 * 1024, "machine-phase-evidence-byte-bound")
            written = W.DWORD()
            write = native.k.WriteFile
            write.argtypes = (W.HANDLE, W.LPVOID, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID)
            buffer = ctypes.create_string_buffer(raw)
            require(write(W.HANDLE(handle), buffer, len(raw), ctypes.byref(written), None)
                    and written.value == len(raw), "machine-phase-evidence-full-write")
            flush = native.k.FlushFileBuffers
            flush.argtypes, flush.restype = (W.HANDLE,), W.BOOL
            require(flush(W.HANDLE(handle)), "machine-phase-evidence-flush")
        finally:
            require(native.k.CloseHandle(W.HANDLE(handle)), "machine-phase-evidence-close")
        require(directory.describe() == directory.opening, "machine-phase-directory-closing")
        owner.guard()
        return {"path": path, "sizeBytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "createOnly": True, "readOnlyProductObservation": True}
    finally:
        directory.close()
