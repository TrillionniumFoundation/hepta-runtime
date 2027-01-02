"""Execute the real usage selector at the established 30s compile/5s run limits."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SELECTED = 'cargo:rustc-cfg=hia_usage_projection_native'


class UsageNativeBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rustc = shutil.which('rustc')
        if rustc is None:
            raise AssertionError('the pinned Rust compiler is required')
        version = subprocess.run([rustc, '--version'], check=True, capture_output=True,
                                 text=True, timeout=15)
        if not version.stdout.startswith('rustc 1.95.0 '):
            raise AssertionError('the usage selector requires Rust 1.95.0')
        directory = tempfile.TemporaryDirectory(prefix='hia-usage-build-')
        cls.addClassCleanup(directory.cleanup)
        cls.binary = Path(directory.name) / 'build-selector'
        result = subprocess.run([rustc, '--edition=2021', str(ROOT / 'build.rs'),
                                 '-o', str(cls.binary)], capture_output=True,
                                text=True, timeout=30)
        if result.returncode:
            raise AssertionError(result.stderr)

    def select(self, profile=None, *, arch='x86_64', os_name='linux', width='64', **profiles):
        env = {'PATH': os.defpath, 'CARGO_CFG_TARGET_ARCH': arch,
               'CARGO_CFG_TARGET_OS': os_name, 'CARGO_CFG_TARGET_POINTER_WIDTH': width}
        if profile is not None:
            env['HEPTA_HIA_USAGE_PROFILE'] = profile
        env.update(profiles)
        return subprocess.run([str(self.binary)], env=env, capture_output=True,
                              text=True, timeout=5)

    def test_native_requires_the_exact_qualified_abi_and_value(self):
        selected = self.select('native-usage-v1')
        self.assertEqual(selected.returncode, 0, selected.stderr)
        self.assertEqual(selected.stdout.splitlines().count(SELECTED), 1)
        for path in ('src/mcp/runtime/request_usage_projection_v1_x86_64.bin',
                     'src/mcp/runtime/request_usage_native_pins.rs',
                     'hia/native/request_usage_projection_v1.hepta',
                     'src/mcp/runtime/fixtures/hia_request_usage_projection_v1/request_usage_projection_v1.hepta'):
            self.assertIn('cargo:rerun-if-changed=' + path, selected.stdout.splitlines())
        for target in ({'arch': 'aarch64'}, {'arch': 'x86'}, {'os_name': 'macos'},
                       {'os_name': 'windows'}, {'width': '32'}, {'width': ''}):
            with self.subTest(target=target):
                refused = self.select('native-usage-v1', **target)
                self.assertNotEqual(refused.returncode, 0)
                self.assertNotIn(SELECTED, refused.stdout.splitlines())

    def test_unknown_and_nonunicode_profiles_are_refused(self):
        for value in ('', 'native-usage-v2', 'NATIVE-USAGE-V1', 'native-usage-v1 ',
                      'native-usage-v1\n', 'reference ', 'default', 'native-usage-v1\udcff'):
            with self.subTest(value=value):
                result = self.select(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(SELECTED, result.stdout.splitlines())

    def test_reference_selection_remains_portable(self):
        for profile in (None, 'reference'):
            for target in ({}, {'arch': 'aarch64', 'os_name': 'macos'},
                           {'os_name': 'windows'}, {'width': '32'}):
                with self.subTest(profile=profile, target=target):
                    result = self.select(profile, **target)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn(SELECTED, result.stdout.splitlines())

    def test_usage_coexists_with_the_original_component_selectors(self):
        profiles = {
            'HEPTA_HIA_REQUEST_HISTORY_PROFILE': 'native-history-v1',
            'HEPTA_HIA_AUDIT_CODEC_PROFILE': 'native-record-json-v1',
            'HEPTA_HIA_ARCHIVE_CODEC_PROFILE': 'native-har1-v1',
            'HEPTA_HIA_PENDING_VIEW_PROFILE': 'native-pending-v2',
            'HEPTA_HIA_BUILD_CONTRACT_PROFILE': 'c703-native-v1',
        }
        result = self.select('native-usage-v1', **profiles)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ('hia_usage_projection_native', 'hia_request_history_native',
                     'hia_audit_codec_native', 'hia_archive_codec_native',
                     'hia_pending_view_native_v2', 'hia_c703_native_contract'):
            self.assertEqual(result.stdout.splitlines().count('cargo:rustc-cfg=' + name), 1)
        for key in profiles:
            refused = self.select('native-usage-v1', **dict(profiles, **{key: 'invalid'}))
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(key, refused.stderr)


if __name__ == '__main__':
    unittest.main()
