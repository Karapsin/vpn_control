"""The hosted Windows full suite must provision its source-locked SDK before its first consumer.

Run49213501610/job151402728783 had24 prerequisite failures: SDK10.0.403 was
absent while10.0.404 existed. This checks the workflow's actual lock-to-setup
handoff; it does not simulate native SDK execution or claim installed-app/TUN acceptance.
"""
import copy
import hashlib
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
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


LAUNCHER = FIXTURE.with_name('windows_integration_launcher')
INSTALLED_SCRIPT = ROOT / 'scripts/test_windows_installed_desktop.ps1'


@unittest.skipUnless(os.name == 'posix' and shutil.which('pwsh'), 'POSIX PowerShell fixture')
class WindowsIntegrationLauncherTests(unittest.TestCase):
    """Run the hosted steps and actual installed-app verifier with inert process peers."""
    def execute(self, workflow, install, *, probe_exit=0, default=False, self_hosted=False):
        rows = steps(workflow, 'windows-full-vpn')
        commands = [row['run'] for row in rows if 'package_windows_desktop.ps1' in row['run']
                    or 'test_windows_installed_desktop.ps1' in row['run']
                    or 'run_desktop_vpn_integration.py' in row['run']]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            scripts = root / 'scripts'
            scripts.mkdir()
            (scripts / INSTALLED_SCRIPT.name).write_bytes(install)
            (scripts / 'package_windows_desktop.ps1').write_text(
                'param([switch]$SkipInstalledPackageRegressionTests)\n'
                'if (!$SkipInstalledPackageRegressionTests) { '
                '& ./scripts/test_windows_installed_desktop.ps1 -PackageRoot dist/windows }\n')
            image = root / 'desktopApp/build/compose/binaries/main/app/vpn-control/vpn-control.exe'
            installed = root / 'local app data/vpn-control/vpn-control.exe'
            helper = installed.parent / 'app/native/windows-amd64/vpn-control-install-helper.exe'
            for file in [image, root / 'dist/windows/sample.msi', helper, root / 'gradlew.bat']:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('#!/bin/sh\necho VPN_INSTALL_HELPER_VALIDATE_ONLY_OK\n')
                file.chmod(0o700)
            if default:
                commands = ['./scripts/test_windows_installed_desktop.ps1 -PackageRoot dist/windows']
            if self_hosted:
                commands.insert(0, "$env:RUNNER_ENVIRONMENT = 'self-hosted'")
            command = root / 'probe.ps1'
            command.write_text((LAUNCHER / 'peers.ps1').read_text() + f'\n$ProbeExit = {probe_exit}\n'
                               + '\n'.join(commands) + '\n')
            run = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', str(command)],
                                 cwd=root, capture_output=True, text=True, timeout=30)
            events = [line[6:] for line in run.stdout.splitlines() if line.startswith('EVENT ')]
            if self_hosted:
                self.assertNotEqual(run.returncode, 0)
                self.assertIn('requires a hosted Windows runner', run.stderr)
                self.assertEqual(events, [])
                return
            self.assertEqual(bool(probe_exit), bool(run.returncode), run.stderr + run.stdout)
            if probe_exit:
                self.assertIn('Full Windows VPN integration failed', run.stderr)
            expected = ['install', f'smoke {installed}', f'smoke {installed}']
            if not default:
                expected.append(f'probe {installed}')
            self.assertEqual(events, expected + ['uninstall'], 'wrong installed launcher or lifecycle')

    def test_hosted_tun_uses_installed_launcher_before_cleanup(self):
        self.execute(WORKFLOW.read_text(), INSTALLED_SCRIPT.read_bytes())

    def test_real_hosted_beforeimage_uses_build_tree_after_uninstall(self):
        before = json.loads((LAUNCHER / 'provenance.json').read_text())['before']
        for name, digest in before.items():
            self.assertEqual(hashlib.sha256((LAUNCHER / name).read_bytes()).hexdigest(), digest)
        with self.assertRaisesRegex(AssertionError, 'wrong installed launcher or lifecycle'):
            self.execute((LAUNCHER / 'workflow.before.yml').read_text(), (LAUNCHER / 'install.before.ps1').read_bytes())

    def test_probe_failure_propagates_and_uninstalls(self):
        self.execute(WORKFLOW.read_text(), INSTALLED_SCRIPT.read_bytes(), probe_exit=1)

    def test_self_hosted_tun_refused_before_install(self):
        self.execute(WORKFLOW.read_text(), INSTALLED_SCRIPT.read_bytes(), self_hosted=True)

    def test_normal_install_checks_never_request_a_tunnel(self):
        self.execute(WORKFLOW.read_text(), INSTALLED_SCRIPT.read_bytes(), default=True)


if __name__ == '__main__':
    unittest.main()
