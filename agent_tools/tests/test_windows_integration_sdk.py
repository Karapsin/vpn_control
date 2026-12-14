"""The hosted Windows full suite must provision its source-locked SDK before its first consumer.

Run49213501610/job151402728783 had24 prerequisite failures: SDK10.0.403 was
absent while10.0.404 existed. This checks the workflow's actual lock-to-setup
handoff; it does not simulate native SDK execution or claim installed-app/TUN acceptance.
"""
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/vpn-integration.yml'
REFERENCE = ROOT / '.github/workflows/windows-desktop.yml'
LOCK = ROOT / 'desktopApp/native/windows/toolchain.lock.json'
GLOBAL = ROOT / 'desktopApp/native/windows/global.json'
FIXTURE = Path(__file__).with_name('fixtures') / 'windows_integration_sdk'


def steps(text, job=None):
    """Read the maintained block-style step declarations; unsupported shape fails closed."""
    lines = text.splitlines()
    if job is not None:
        starts = [i for i, line in enumerate(lines) if line == '  ' + job + ':']
        if len(starts) != 1:
            raise ValueError('windows integration job unavailable')
        start = starts[0] + 1
        end = next((i for i in range(start, len(lines)) if lines[i].strip() and not lines[i].startswith('    ')), len(lines))
        lines = lines[start:end]
    starts = [i for i, line in enumerate(lines) if line.startswith('      - name: ')]
    result = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        body = lines[start:end]
        row = {'name': body[0].removeprefix('      - name: '), 'raw': '\n'.join(body)}
        for key in ('id', 'uses', 'shell', 'if'):
            values = [line.removeprefix('        ' + key + ': ').split(' # ', 1)[0] for line in body if line.startswith('        ' + key + ': ')]
            if len(values) > 1:
                raise ValueError('duplicate step key')
            if values:
                row[key] = values[0]
        run = next((i for i, line in enumerate(body) if line.startswith('        run: ')), None)
        row['run'] = '' if run is None else ('\n'.join(line[10:] for line in body[run + 1:] if line.startswith('          ')) if body[run] == '        run: |' else body[run].removeprefix('        run: '))
        version = [line.removeprefix('          dotnet-version: ') for line in body if line.startswith('          dotnet-version: ')]
        if version:
            if len(version) != 1:
                raise ValueError('ambiguous SDK version input')
            row['dotnetVersion'] = version[0]
        result.append(row)
    return result


def sdk_handoff(rows, before):
    setups = [(i, row) for i, row in enumerate(rows) if row.get('uses', '').startswith('actions/setup-dotnet@') and i < before]
    if not setups:
        raise ValueError('source-locked SDK is not provisioned before desktop execution')
    for index, setup in setups:
        if 'if' in setup or re.fullmatch(r'actions/setup-dotnet@[0-9a-f]{40}', setup['uses']) is None:
            raise ValueError('SDK setup must be unconditional and action-pinned')
        match = re.fullmatch(r'\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}', setup.get('dotnetVersion', ''))
        if match is None:
            raise ValueError('SDK setup must consume the committed lock reader output')
        readers = [row for row in rows[:index] if row.get('id') == match[1]]
        if len(readers) != 1 or readers[0].get('shell') != 'pwsh' or 'if' in readers[0]:
            raise ValueError('SDK lock reader unavailable before setup')
        reader = readers[0]
        statements = [line.strip() for line in reader['run'].splitlines() if line.strip()]
        loaded = re.fullmatch(r'\$(\w+) = Get-Content desktopApp/native/windows/toolchain\.lock\.json -Raw \| ConvertFrom-Json', statements[0] if statements else '')
        if loaded is None or statements[1:] != ['"' + match[2] + '=$($' + loaded[1] + '.sdkVersion)" | Out-File -FilePath $env:GITHUB_OUTPUT -Encoding utf8 -Append']:
            raise ValueError('SDK version is not read from the committed lock')
        return setup['uses'], reader['run'], setup['dotnetVersion']
    raise ValueError('SDK provisioning unavailable')


def validate(workflow, reference, lock, global_json):
    rows = steps(workflow, 'windows-full-vpn')
    consumers = [i for i, row in enumerate(rows) if re.search(r'(?:gradlew(?:\.bat)?|scripts[\\/]package_windows_desktop\.ps1)', row['run'])]
    if not consumers:
        raise ValueError('desktop execution consumer unavailable')
    actual = sdk_handoff(rows, min(consumers))
    baseline = sdk_handoff(steps(reference), len(steps(reference)))
    if actual != baseline:
        raise ValueError('Windows integration SDK provisioning differs from required package workflow')
    sdk = global_json['sdk']
    if sdk['version'] != lock['sdkVersion'] or sdk['rollForward'] != 'disable' or sdk['allowPrerelease'] is not False:
        raise ValueError('exact source SDK pin changed')
    return lock['sdkVersion']


class WindowsIntegrationSdkTests(unittest.TestCase):
    def current(self, text=None):
        return validate(WORKFLOW.read_text() if text is None else text, REFERENCE.read_text(), json.loads(LOCK.read_text()), json.loads(GLOBAL.read_text()))

    def test_windows_full_suite_provisions_locked_sdk_before_first_consumer(self):
        self.assertEqual(json.loads(LOCK.read_text())['sdkVersion'], self.current())

    def test_actual_hosted_beforeimage_refuses_the_same_locked_sdk_admission(self):
        raw = (FIXTURE / 'workflow.before.yml').read_bytes()
        provenance = json.loads((FIXTURE / 'provenance.json').read_text())
        self.assertEqual((provenance['sourceBytes'], provenance['sourceSha256']), (len(raw), hashlib.sha256(raw).hexdigest()))
        with self.assertRaisesRegex(ValueError, 'not provisioned before desktop execution'):
            self.current(raw.decode())
        self.current()

    def test_setup_after_the_first_consumer_does_not_count(self):
        rows = steps(WORKFLOW.read_text(), 'windows-full-vpn')
        setups = [row for row in rows if row.get('uses', '').startswith('actions/setup-dotnet@')]
        deferred = [row for row in rows if row not in setups] + setups
        first = next(i for i, row in enumerate(deferred) if 'package_windows_desktop.ps1' in row['run'])
        with self.assertRaisesRegex(ValueError, 'not provisioned before desktop execution'):
            sdk_handoff(deferred, first)

    def test_hardcoded_or_conditional_sdk_setup_does_not_satisfy_lock_handoff(self):
        original = steps(WORKFLOW.read_text(), 'windows-full-vpn')
        for key, value in [('dotnetVersion', '10.0.404'), ('if', 'false')]:
            with self.subTest(key=key):
                rows = copy.deepcopy(original)
                setup = next(row for row in rows if row.get('uses', '').startswith('actions/setup-dotnet@'))
                setup[key] = value
                with self.assertRaises(ValueError):
                    sdk_handoff(rows, len(rows))


if __name__ == '__main__':
    unittest.main()
