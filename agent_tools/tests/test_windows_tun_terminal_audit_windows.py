"""Hosted Windows component qualification on own unit files and inert DATA.

No SYSTEM launch, product stage, actor, controller, collector admission or
TerminalAuditProof is created. This cannot qualify the composed product scenario.
On other platforms these actual-OS tests skip; portable causal tests stay separate.
"""
import ast
import base64
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_NATIVE_SHA = 'f7cbf95f69ecb67394468faf63bed92aea685074afe56bfb07cdfb0c66192707'
EXPECTED_OWNER_SHA = 'f630b483af350391f23bfa5e6d5200a668cbee6aef50711394881952183cadf9'
EXPECTED_BOOTSTRAP_SHA = '72367293f55904741abe97826a22bc3b31014339c1d8b6ce96bb5f3572f909cf'
EXPECTED_OLD_BOOTSTRAP_SHA = '779a1bb40bf9836ec4a395206d0ed6089cb3b6ab0b8e9451c56d1cfa2a0739e3'
OP = '11111111-2222-4333-8444-555555555555'
ORDINARY = '22222222-3333-4444-8555-666666666666'


def load_native():
    path = ROOT / 'windows_tun_native_observer.py'
    if hashlib.sha256(path.read_bytes()).hexdigest() != EXPECTED_NATIVE_SHA:
        raise AssertionError('reviewed native component bytes changed; requalification required')
    spec = importlib.util.spec_from_file_location('_hosted_unit_terminal_audit_native', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def powershell(script):
    exe = shutil.which('powershell.exe')
    if not exe:
        raise AssertionError('Windows PowerShell5.1 is required for qualification')
    result = subprocess.run([exe, '-NoLogo', '-NoProfile', '-NonInteractive',
                             '-EncodedCommand', base64.b64encode(script.encode('utf-16-le')).decode()],
                            capture_output=True, timeout=15, check=False)
    if result.returncode or result.stderr:
        raise AssertionError(('unit-powershell-failed', result.returncode, result.stderr[:4096]))
    return json.loads(result.stdout.decode('utf-8-sig').strip())


@unittest.skipUnless(os.name == 'nt' and ctypes.sizeof(ctypes.c_void_p) == 8,
                     'requires actual hosted Windows amd64; no native qualification on this host')
class HostedWindowsAuditComponentTests(unittest.TestCase):
    def test_actual_api_on_only_owned_unit_files(self):
        # No elevation or privilege request. Default hosted test identity must not be SYSTEM.
        identity = powershell("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                              "@{sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
                              "major=$PSVersionTable.PSVersion.Major;minor=$PSVersionTable.PSVersion.Minor}|ConvertTo-Json -Compress")
        self.assertNotEqual(identity['sid'], 'S-1-5-18')
        self.assertEqual((identity['major'], identity['minor']), (5, 1))
        native = load_native()
        source = ROOT / 'windows_tun_native_observer.py'
        source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
        pid, deadline = os.getpid(), time.monotonic() + 15
        class UnitContext:
            def guard_context(self):
                if os.getpid() != pid or time.monotonic() >= deadline:
                    raise ValueError('unit-context-or-budget-changed')
                if hashlib.sha256(source.read_bytes()).hexdigest() != source_sha:
                    raise ValueError('unit-source-changed')
        directory = Path(tempfile.mkdtemp(prefix='vc-terminal-audit-unit-')).resolve()
        paths = [directory / 'unit-alpha.bin', directory / 'unit-beta.bin']
        contents = [b'unit-one\x00\xff', b'unit-two' * 128]
        for path, raw in zip(paths, contents):
            with path.open('xb') as stream:
                stream.write(raw)
        expected_generations = {path: (path.stat().st_dev, path.stat().st_ino) for path in [directory] + paths}
        api = None
        closed = False
        try:
            self.assertEqual(PureWindowsPath(directory).drive.casefold(), 'c:')
            api = native._AuditApi(UnitContext())
            api.end = deadline
            parent = api.root()
            for component in PureWindowsPath(directory).parts[1:]:
                parent = api.child(parent, component, True)
            opening = api.snapshot(parent)
            self.assertEqual({row['name'] for row in api.inventory(parent)}, {p.name for p in paths})
            for path, raw in zip(paths, contents):
                child = api.child(parent, path.name, False)
                record = {}
                self.assertEqual(api.read_equal(child, record), raw)
                self.assertTrue(record['firstEof'] and record['secondEof'] and record['equal'])
                self.assertEqual(record['sha256'], hashlib.sha256(raw).hexdigest())
                self.assertEqual(len(api.legacy(child)), 24)
                self.assertEqual(len(record['opening']['nativeId']), 48)
                api.close_one(child)
                reopened = api.child(parent, path.name, False)
                self.assertEqual(api.snapshot(reopened), record['closing'])
                api.close_one(reopened)
            self.assertEqual(api.snapshot(parent), opening)
        finally:
            if api is not None:
                api.close()  # Cleanup is deliberately independent of UnitContext/budget.
                closed = True
            if closed:
                # Delete only exactly created files after own native-handle closure and identity check.
                for path in paths:
                    self.assertEqual((path.stat(follow_symlinks=False).st_dev, path.stat(follow_symlinks=False).st_ino), expected_generations[path])
                    path.unlink()
                self.assertEqual((directory.stat(follow_symlinks=False).st_dev, directory.stat(follow_symlinks=False).st_ino), expected_generations[directory])
                directory.rmdir()

    def test_actual_powershell_scope_and_count_guards_old_red_fixed_green(self):
        old_raw = (Path(__file__).with_name('fixtures') / 'windows_tun_terminal_audit_bootstrap.before.ps1').read_bytes()
        fixed_raw = (ROOT / 'windows_system_collector/system_bootstrap_template.ps1').read_bytes()
        self.assertEqual(hashlib.sha256(old_raw).hexdigest(), EXPECTED_OLD_BOOTSTRAP_SHA)
        self.assertEqual(hashlib.sha256(fixed_raw).hexdigest(), EXPECTED_BOOTSTRAP_SHA, 'reviewed PS bytes changed; requalification required')
        old, fixed = old_raw.decode('utf-8'), fixed_raw.decode('utf-8')
        def fragments(text, scope):
            lines = text.splitlines()
            join = [x for x in lines if x.startswith('if($r.schemaVersion -ne 1 -or $r.operationId')]
            count = [x for x in lines if x.startswith('$requiredRoleCount=') or x.startswith('if(@($r.modules.PSObject.Properties).Count -ne ')]
            self.assertEqual(len(join), 1)
            self.assertEqual(len(count), 2 if text is fixed else 1)
            return '\n'.join(join + count).replace('@@OPERATION@@', OP).replace('@@ORDINARY_OPERATION@@', ORDINARY).replace('@@SCOPE@@', scope)
        for scope, count, data_scope, expected_old, expected_fixed in [
                ('tun-seed', 11, 'tun-seed', 'SC_FIXED_SOURCE_ROLE_COUNT', 'CONTINUATION_DENIED'),
                ('tun-seed', 10, 'tun-seed', 'SC_FIXED_SOURCE_ROLE_COUNT', 'SC_FIXED_SOURCE_ROLE_COUNT'),
                ('tun-seed', 12, 'tun-seed', 'SC_FIXED_SOURCE_ROLE_COUNT', 'SC_FIXED_SOURCE_ROLE_COUNT'),
                ('tun-seed', 11, 'tun', 'SYSTEM_REQUEST_OPERATION_JOIN', 'SYSTEM_REQUEST_OPERATION_JOIN'),
                ('tun', 10, 'tun', 'SC_FIXED_SOURCE_ROLE_COUNT', 'CONTINUATION_DENIED'),
                ('update', 9, 'update', 'CONTINUATION_DENIED', 'CONTINUATION_DENIED'),
                ('tun', 9, 'tun', 'CONTINUATION_DENIED', 'SC_FIXED_SOURCE_ROLE_COUNT'),
                ('tun', 11, 'tun', 'SC_FIXED_SOURCE_ROLE_COUNT', 'SC_FIXED_SOURCE_ROLE_COUNT'),
                ('tun', 10, 'update', 'SYSTEM_REQUEST_OPERATION_JOIN', 'SYSTEM_REQUEST_OPERATION_JOIN')]:
            data = {'schemaVersion': 1, 'operationId': OP, 'ordinaryTaskOperationId': ORDINARY,
                    'scope': data_scope, 'requestPath': 'unit-data-only',
                    'modules': {'fixture-role-' + str(n): {'unitData': True} for n in range(count)}}
            encoded = base64.b64encode(json.dumps(data).encode()).decode()
            for label, text, expected in [('old', old, expected_old), ('fixed', fixed, expected_fixed)]:
                script = ("Set-StrictMode -Version Latest;$ErrorActionPreference='Stop';"
                          "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                          "$r=ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "')));"
                          "$requestRecord=@{path='unit-data-only'};try{\n" + fragments(text, scope) +
                          "\nthrow 'CONTINUATION_DENIED'}catch{"
                          "@{reason=$_.Exception.Message;major=$PSVersionTable.PSVersion.Major;minor=$PSVersionTable.PSVersion.Minor}|ConvertTo-Json -Compress}")
                with self.subTest(scope=scope, count=count, dataScope=data_scope, version=label):
                    result = powershell(script)
                    self.assertEqual((result['major'], result['minor']), (5, 1))
                    self.assertEqual(result['reason'], expected)

    def test_actual_owner_driver_hash_guard_old_red_fixed_denied_dispatch(self):
        path = ROOT / 'windows_ordinary_process_owner.py'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), EXPECTED_OWNER_SHA,
                         'reviewed Owner bytes changed; requalification required')
        spec = importlib.util.spec_from_file_location('_hosted_unit_pin_owner', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        before = Path(__file__).with_name('fixtures') / 'windows_tun_audit_owner_dispatch.before.source'
        scope = vars(module).copy()
        exec(compile(before.read_bytes(), str(before), 'exec'), scope)
        driver = str(path.with_name('windows_ordinary_dedicated_driver.py'))
        driver_sha = hashlib.sha256(Path(driver).read_bytes()).hexdigest()
        owner = types.SimpleNamespace(request={'action': 'windows-proxy-lifecycle'},
                                      by_path={driver.casefold(): types.SimpleNamespace(record={'sha256': driver_sha})})
        with self.assertRaisesRegex(ValueError, '^held-fixed-dedicated-driver-source$'):
            scope['run'](owner)
        class Frontier(BaseException):
            pass
        function = module.Owner.run
        node = next(x for n in ast.parse(path.read_bytes()).body if isinstance(n, ast.ClassDef)
                    and n.name == 'Owner' for x in n.body if isinstance(x, ast.FunctionDef) and x.name == 'run')
        line = next(x.lineno for x in ast.walk(node) if isinstance(x, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'driver' for t in x.targets))
        def trace(frame, event, arg):
            if frame.f_code is function.__code__ and event == 'line' and frame.f_lineno == line:
                raise Frontier()
            return trace
        saved = sys.gettrace()
        try:
            sys.settrace(trace)
            with self.assertRaises(Frontier):
                function(owner)
        finally:
            sys.settrace(saved)


if __name__ == '__main__':
    unittest.main(verbosity=2)
