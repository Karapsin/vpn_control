"""Actual-runtime-only hosted component tests on own unit files and inert DATA.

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
EXPECTED_BOOTSTRAP_SHA = '72367293f55904741abe97826a22bc3b31014339c1d8b6ce96bb5f3572f909cf'
EXPECTED_OLD_BOOTSTRAP_SHA = '779a1bb40bf9836ec4a395206d0ed6089cb3b6ab0b8e9451c56d1cfa2a0739e3'
OP = '11111111-2222-4333-8444-555555555555'
ORDINARY = '22222222-3333-4444-8555-666666666666'


BEFORE_NATIVE_SHA = '5b64377c177bad09bbb1becf66a7b907797267111afe95534c1a465ca1a95828'
FIXTURES = Path(__file__).with_name('fixtures') / 'windows_tun_terminal_audit_qualification'


def qualified_native_bytes():
    production = ROOT / 'windows_tun_native_observer.py'
    actual = production.read_bytes()
    actual_sha = hashlib.sha256(actual).hexdigest()
    if actual_sha != EXPECTED_NATIVE_SHA:
        raise AssertionError('actual production native source differs; fixture fallback forbidden')
    return production, actual, actual_sha


def load_native():
    path, raw, _ = qualified_native_bytes()
    module = types.ModuleType('_hosted_unit_terminal_audit_native')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def qualified_template_bytes():
    production = ROOT / 'windows_system_collector/system_bootstrap_template.ps1'
    actual = production.read_bytes()
    if hashlib.sha256(actual).hexdigest() != EXPECTED_BOOTSTRAP_SHA:
        raise AssertionError('actual production template differs; fixture fallback forbidden')
    return actual


ORIGINAL_POWERSHELL_HELPER_SHA = 'b1359c53e5be08de9cb36c87065ca9b08303e929210741fc4725f5f1e33d8b1b'


def original_powershell():
    path = FIXTURES / 'powershell-progress.before.source'
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ORIGINAL_POWERSHELL_HELPER_SHA:
        raise AssertionError('authentic failed PowerShell helper changed')
    namespace = globals().copy()
    exec(compile(raw, str(path), 'exec'), namespace)
    return namespace['powershell']


def powershell(script):
    script = "$ProgressPreference='SilentlyContinue'\n" + script
    exe = shutil.which('powershell.exe')
    if not exe:
        raise AssertionError('Windows PowerShell5.1 is required for qualification')
    result = subprocess.run([exe, '-NoLogo', '-NoProfile', '-NonInteractive',
                             '-EncodedCommand', base64.b64encode(script.encode('utf-16-le')).decode()],
                            capture_output=True, timeout=15, check=False)
    if result.returncode or result.stderr:
        raise AssertionError(('unit-powershell-failed', result.returncode, result.stderr[:4096]))
    return json.loads(result.stdout.decode('utf-8-sig').strip())


class ActualRuntimeSourceGuardTests(unittest.TestCase):
    def test_conscious_actual_runtime_switch_and_full_reversion_refusal(self):
        # Owned filesystem counterfactual; never reads or modifies actual canonical runtime here.
        global ROOT, FIXTURES
        saved_root, saved_fixtures = ROOT, FIXTURES
        history = FIXTURES / 'qualification-temporary-phase.before.source'
        temporary_phase = globals().copy()
        exec(compile(history.read_bytes(), str(history), 'exec'), temporary_phase)
        current = qualified_native_bytes()[1]
        proposed_sha = '08c6d2b781b71028c48e6380aefa6fe2a8acda360e8130db3ea8c587e42f85d9'
        temporary_phase['EXPECTED_NATIVE_SHA'] = proposed_sha
        native = (FIXTURES / 'native-observer.proposed.source').read_bytes()
        native_before = (FIXTURES / 'native-observer.before.source').read_bytes()
        template = qualified_template_bytes()
        historical = (FIXTURES / 'bootstrap.proposed.ps1').read_bytes()
        historical_sha = 'f79882b40f88e0ce2da70ba136b4b5e91264ebd276f9e2b57c20571ab95e67f1'
        temporary_phase['EXPECTED_BOOTSTRAP_SHA'] = historical_sha
        self.assertEqual(hashlib.sha256(historical).hexdigest(), historical_sha)
        template_before = (FIXTURES / 'bootstrap.before.ps1').read_bytes()
        self.assertEqual(hashlib.sha256(native).hexdigest(), proposed_sha)
        self.assertEqual(hashlib.sha256(native_before).hexdigest(), BEFORE_NATIVE_SHA)
        self.assertEqual(hashlib.sha256(template).hexdigest(), EXPECTED_BOOTSTRAP_SHA)
        self.assertEqual(hashlib.sha256(template_before).hexdigest(), EXPECTED_OLD_BOOTSTRAP_SHA)
        with tempfile.TemporaryDirectory(prefix='vc-actual-runtime-transition-') as folder:
            ROOT = Path(folder) / 'production'
            FIXTURES = Path(folder) / 'saved-fixture-data'
            ROOT.mkdir(); FIXTURES.mkdir()
            production = ROOT / 'windows_tun_native_observer.py'
            templates = ROOT / 'windows_system_collector'
            templates.mkdir()
            production_template = templates / 'system_bootstrap_template.ps1'
            (FIXTURES / 'native-observer.proposed.source').write_bytes(native)
            (FIXTURES / 'bootstrap.proposed.ps1').write_bytes(historical)
            temporary_phase['ROOT'], temporary_phase['FIXTURES'] = ROOT, FIXTURES
            try:
                production.write_bytes(current)
                production_template.write_bytes(template)
                # The consciously retired BEFORE-only phase refuses integrated production.
                for getter in ('qualified_native_bytes', 'qualified_template_bytes'):
                    with self.assertRaisesRegex(AssertionError, 'temporary BEFORE-only qualification refuses changed production'):
                        temporary_phase[getter]()
                path, raw, digest = qualified_native_bytes()
                self.assertEqual(path, production)
                self.assertEqual(raw, production.read_bytes())
                self.assertEqual(digest, EXPECTED_NATIVE_SHA)
                self.assertEqual(Path(load_native().__file__), production)
                self.assertEqual(qualified_template_bytes(), production_template.read_bytes())
                # Saved DATA must never provide the integrated runtime, even when present and correct.
                production.write_bytes(native_before)
                production_template.write_bytes(template_before)
                self.assertEqual(hashlib.sha256(temporary_phase['qualified_native_bytes']()[1]).hexdigest(), proposed_sha)
                self.assertEqual(hashlib.sha256(temporary_phase['qualified_template_bytes']()).hexdigest(), historical_sha)
                for getter in (qualified_native_bytes, qualified_template_bytes):
                    with self.assertRaisesRegex(AssertionError, 'fixture fallback forbidden'):
                        getter()
                # Corrupt saved DATA cannot affect valid actual runtime; the new getters never read it.
                production.write_bytes(current)
                production_template.write_bytes(template)
                (FIXTURES / 'native-observer.proposed.source').write_bytes(b'corrupt saved DATA')
                (FIXTURES / 'bootstrap.proposed.ps1').write_bytes(b'corrupt saved DATA')
                self.assertEqual(qualified_native_bytes()[1], current)
                self.assertEqual(qualified_template_bytes(), template)
                production.write_bytes(b'unknown runtime')
                production_template.write_bytes(b'unknown template')
                for getter in (qualified_native_bytes, qualified_template_bytes):
                    with self.assertRaisesRegex(AssertionError, 'fixture fallback forbidden'):
                        getter()
            finally:
                ROOT, FIXTURES = saved_root, saved_fixtures


@unittest.skipUnless(os.name == 'nt' and ctypes.sizeof(ctypes.c_void_p) == 8,
                     'requires actual hosted Windows amd64; no native qualification on this host')
class HostedWindowsAuditQualificationTests(unittest.TestCase):
    def test_actual_api_on_only_owned_unit_files(self):
        # No elevation or privilege request. Default hosted test identity must not be SYSTEM.
        identity = powershell("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
                              "@{sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
                              "major=$PSVersionTable.PSVersion.Major;minor=$PSVersionTable.PSVersion.Minor}|ConvertTo-Json -Compress")
        self.assertNotEqual(identity['sid'], 'S-1-5-18')
        self.assertEqual((identity['major'], identity['minor']), (5, 1))
        native = load_native()
        source, source_raw, production_sha = qualified_native_bytes()
        source_sha = hashlib.sha256(source_raw).hexdigest()
        pid, deadline = os.getpid(), time.monotonic() + 15
        class UnitContext:
            def guard_context(self):
                if os.getpid() != pid or time.monotonic() >= deadline:
                    raise ValueError('unit-context-or-budget-changed')
                current_path, current_raw, current_production_sha = qualified_native_bytes()
                if current_path != source or current_production_sha != production_sha or hashlib.sha256(current_raw).hexdigest() != source_sha:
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
        old_raw = (FIXTURES / 'bootstrap.before.ps1').read_bytes()
        fixed_raw = qualified_template_bytes()
        self.assertEqual(hashlib.sha256(old_raw).hexdigest(), EXPECTED_OLD_BOOTSTRAP_SHA)
        self.assertEqual(hashlib.sha256(fixed_raw).hexdigest(), EXPECTED_BOOTSTRAP_SHA)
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

    def test_actual_native_progress_old_helper_red_fixed_green(self):
        script = (
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
            "Write-Progress -Activity 'VPN Control unit progress' -Status 'bounded native fixture' -PercentComplete 50;"
            "$reply='{\"case\":\"progress\",\"major\":'+[string]$PSVersionTable.PSVersion.Major+',\"minor\":'+[string]$PSVersionTable.PSVersion.Minor+'}';"
            "[Console]::WriteLine($reply)"
        )
        with self.assertRaises(AssertionError) as caught:
            original_powershell()(script)
        failure = caught.exception.args[0]
        self.assertEqual(failure[:2], ('unit-powershell-failed', 0))
        raw = failure[2]
        self.assertTrue(0 < len(raw) < 4096, 'controlled native RED stderr must fit the authentic helper capture')
        self.assertIn(b'#< CLIXML', raw)
        self.assertIn(b'S="progress"', raw)
        value = powershell(script)
        self.assertEqual(value, {'case': 'progress', 'major': 5, 'minor': 1})
        print(json.dumps({'nativeCausal': 'powershell-progress-generation', 'beforeHelperSha256': ORIGINAL_POWERSHELL_HELPER_SHA,
                          'beforeReturnCode': 0, 'beforeCapturedStderrBytes': len(raw),
                          'beforeCapturedStderrSha256': hashlib.sha256(raw).hexdigest(),
                          'beforeCapturedStderrBase64': base64.b64encode(raw).decode(),
                          'fixedReply': value, 'stderrWasSuppressedAtGeneration': True,
                          'stderrFilterOrIgnore': False}, sort_keys=True))

    def test_actual_native_stderr_and_errors_remain_refused(self):
        cases = [
            ("[Console]::Error.WriteLine('UNIT_GENUINE_STDERR');[Console]::WriteLine('{}')", b'UNIT_GENUINE_STDERR', False),
            ("Write-Error 'UNIT_NONTERMINATING_ERROR' -ErrorAction Continue;[Console]::WriteLine('{}')", b'UNIT_NONTERMINATING_ERROR', False),
            ("throw 'UNIT_TERMINATING_ERROR'", b'UNIT_TERMINATING_ERROR', True),
        ]
        records = []
        for script, marker, nonzero in cases:
            with self.subTest(marker=marker), self.assertRaises(AssertionError) as caught:
                powershell(script)
            failure = caught.exception.args[0]
            self.assertEqual(failure[0], 'unit-powershell-failed')
            self.assertEqual(failure[1] != 0, nonzero)
            self.assertTrue(0 < len(failure[2]) < 4096)
            self.assertIn(marker, failure[2])
            records.append({'marker': marker.decode(), 'returnCode': failure[1],
                            'capturedStderrBytes': len(failure[2]),
                            'capturedStderrSha256': hashlib.sha256(failure[2]).hexdigest(),
                            'capturedStderrBase64': base64.b64encode(failure[2]).decode()})
        print(json.dumps({'nativeCausal': 'powershell-real-errors-still-refused', 'records': records,
                          'stderrFilterOrIgnore': False}, sort_keys=True))




if __name__ == '__main__':
    unittest.main(verbosity=2)
