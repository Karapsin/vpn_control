"""Executable retained SDK mount selection, using owned filesystem inputs."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from agent_tools.tests import red_gate


FIXTURES = Path(__file__).with_name('fixtures') / 'recovered_namespace_sdk_mounts'
PROVENANCE_SHA256 = 'afa700fa1e87af114a949a4df1e2036f41f723c787ea213ca303d3af329e0662'
BEFORE = 'VPN_CONTROL_SDK_MOUNT_BEFORE'


def fixture(name):
    raw = (FIXTURES / 'provenance.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROVENANCE_SHA256:
        raise ValueError('sdk_mount_provenance_changed')
    pin = json.loads(raw)['files'][name]
    source = (FIXTURES / name).read_bytes()
    if len(source) != pin['bytes'] or hashlib.sha256(source).hexdigest() != pin['sha256']:
        raise ValueError('sdk_mount_fixture_changed')
    return source


class RecoveredSdkMountTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.base, self.staging = self.root / 'system-sdk', self.root / 'published-sdk'
        self.expected = {
            'basePlatform': self.base / 'platforms/android-35',
            'baseBuildTools': self.base / 'build-tools/35.0.0',
            'baseLicenses': self.base / 'licenses',
        }
        for relative in ('licenses', 'platforms/android-35', 'build-tools/35.0.0'):
            (self.base / relative).mkdir(parents=True)
            (self.staging / relative).mkdir(parents=True)
        for role, package in [('basePlatform', 'platforms;android-35'), ('baseBuildTools', 'build-tools;35.0.0')]:
            (self.expected[role] / 'package.xml').write_text('<sdk><localPackage path="' + package + '"/></sdk>')
            (self.expected[role] / 'source.properties').write_text('Pkg.Revision=35\n')
        (self.expected['basePlatform'] / 'android.jar').write_bytes(b'owned jar identity fixture')
        (self.expected['baseBuildTools'] / 'aapt2').write_bytes(b'owned executable identity fixture')
        (self.expected['baseBuildTools'] / 'aapt2').chmod(0o700)
        (self.expected['baseLicenses'] / 'android-sdk-license').write_text('\n' + 'a' * 40)
        (self.staging / 'ndk/28.2.13676358').mkdir(parents=True)
        (self.staging / 'cmake/3.22.1').mkdir(parents=True)

    def resolve(self, arm=None):
        arm = arm or ('before' if os.environ.get(BEFORE) == '1' else 'fixed')
        namespace = {'Path': Path, 'os': os, 'SDK': self.staging, 'BASE_SDK': self.base,
                     'HERE': self.root, 'OLD': self.root / 'original-worker',
                     'NODE': self.root / 'node', 'XVFB': self.root / 'xvfb', 'LOGICAL': '/logical/source'}
        exec(compile(fixture('role-selector.' + arm + '.source'), '<retained-sdk-role-selector>', 'exec'), namespace)
        return namespace['qualified_sdk_mount_paths'](self.root / 'work', self.root / 'run')

    def test_base_platform_mount_exposes_existing_jar(self):
        selected = self.resolve()['basePlatform']
        self.assertEqual(b'owned jar identity fixture', (selected / 'android.jar').read_bytes())
        self.assertEqual(self.expected['basePlatform'], selected)

    def test_base_build_tools_mount_exposes_existing_executable(self):
        selected = self.resolve()['baseBuildTools']
        self.assertEqual(b'owned executable identity fixture', (selected / 'aapt2').read_bytes())
        self.assertTrue(os.access(selected / 'aapt2', os.X_OK))

    def test_base_license_mount_exposes_existing_acceptance_file(self):
        selected = self.resolve()['baseLicenses']
        self.assertEqual('\n' + 'a' * 40, (selected / 'android-sdk-license').read_text())
        self.assertEqual([], list((self.staging / 'licenses').iterdir()))

    def test_published_ndk_and_cmake_stay_on_the_separate_staging_source(self):
        selected = self.resolve()
        self.assertEqual(self.staging / 'ndk/28.2.13676358', selected['publishedNdk'])
        self.assertEqual(self.staging / 'cmake/3.22.1', selected['publishedCmake'])

    def test_missing_package_or_license_refuses_before_any_launch(self):
        for role, name in [('basePlatform', 'android.jar'), ('baseBuildTools', 'aapt2'), ('baseLicenses', 'android-sdk-license')]:
            path = self.expected[role] / name
            original = path.read_bytes()
            mode = path.stat().st_mode & 0o777
            path.unlink()
            try:
                with self.assertRaisesRegex(RuntimeError, 'sdk_mount_required_file:' + role + '/' + name):
                    self.resolve('fixed')
            finally:
                path.write_bytes(original)
                path.chmod(mode)

    def test_wrong_package_and_invalid_existing_license_refuse(self):
        metadata = self.expected['basePlatform'] / 'package.xml'
        original = metadata.read_bytes()
        metadata.write_text('<sdk><localPackage path="platforms;android-34"/></sdk>')
        with self.assertRaisesRegex(RuntimeError, 'sdk_mount_package_identity:basePlatform'):
            self.resolve('fixed')
        metadata.write_bytes(original)
        (self.expected['baseLicenses'] / 'android-sdk-license').write_text('not an existing SDK license hash\n')
        with self.assertRaisesRegex(RuntimeError, 'sdk_mount_existing_license_invalid'):
            self.resolve('fixed')

    def test_existing_vendor_license_whitespace_is_not_new_acceptance(self):
        original = (self.expected['baseLicenses'] / 'android-sdk-license').read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'sdk_mount_existing_license_invalid'):
            self.resolve('guard-before')
        self.resolve('fixed')
        self.assertEqual(original, (self.expected['baseLicenses'] / 'android-sdk-license').read_bytes())

    def test_original_android_gradle_failure_is_retained(self):
        self.assertIn('License for package Android SDK Build-Tools 35 not accepted.', fixture('original-stdout.txt').decode())
        self.assertIn('platforms;android-35 Android SDK Platform 35', fixture('original-stderr.txt').decode())

    def test_original_selection_fails_all_three_positive_oracles(self):
        if not red_gate.red_required(self, FIXTURES / 'role-selector.before.source'):
            return
        names = ['test_base_platform_mount_exposes_existing_jar',
                 'test_base_build_tools_mount_exposes_existing_executable',
                 'test_base_license_mount_exposes_existing_acceptance_file']
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, {BEFORE: '1'}):
            unittest.TestSuite(type(self)(name) for name in names).run(result)
        self.assertEqual(3, result.testsRun)
        self.assertEqual([], result.failures)
        self.assertEqual(3, len(result.errors))
        self.assertTrue(all('FileNotFoundError' in trace for _, trace in result.errors))


if __name__ == '__main__':
    unittest.main()
