# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise original packer refusal with real report custody, no native call."""
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_current_member_compiler as current
import public_current_build_custody as custody
import public_current_pack as packing
import test_hia_current_build_custody as controls


class CurrentPackCustodyControls(unittest.TestCase):
    def rejected_pack(self, owner):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary).resolve()
            (out / 'relocations.stdout').write_bytes(b'unexpected relocation\n')
            execute = mock.Mock(return_value={'source_control': True})
            owner.compile_linker = mock.Mock(side_effect=AssertionError('native call must not start'))
            with self.assertRaisesRegex(ValueError, 'unexpected relocation'):
                packing.pack(out, owner, [], {}, {}, {}, [], execute, ROOT,
                    create_images=[], body_images=[], authority_images=[], batch_images=[], extract_images=[])
            owner.compile_linker.assert_not_called()
            execute.assert_called_once_with(out, 'relocations', ['readelf', '-r', str(out / 'bridge.o')], 30)
            report = json.loads((out / 'CURRENT_PACKER_SOURCE_RELATION.json').read_bytes())
            self.assertFalse(report['actual_original_guarded_pack_executed'])
            self.assertFalse(report['public_behavior_qualified'])
            self.assertTrue(report['whole_original_source_inverse_exact'])
            return report

    def test_v2_reaches_original_guard_with_complete_custody_and_no_single_seed(self):
        control = controls.CurrentBuildCustodyControls()
        self.addCleanup(control.doCleanups)
        fixture = control.fixture()
        report = self.rejected_pack(fixture.owner)
        custody.check_compiler_fields(fixture.owner, report)
        self.assertEqual(report['compiler_custody'], fixture.metadata['compiler_custody'])
        self.assertNotIn('compiler_image_sha256', report)

    def test_v1_keeps_original_single_image_report_and_original_guard(self):
        owner = current.CurrentPublicCompiler.__new__(current.CurrentPublicCompiler)
        owner._v2 = False
        owner.runtime = ROOT
        owner.identity = {'commit': 'a' * 40, 'tree': 'b' * 40}
        owner.runtime_tuple = {'commit': 'c' * 40, 'tree': 'd' * 40}
        owner._core = types.SimpleNamespace(compiler_sha256='e' * 64)
        owner._recheck = mock.Mock()
        report = self.rejected_pack(owner)
        self.assertEqual(report['compiler_image_sha256'], 'e' * 64)
        self.assertNotIn('compiler_custody', report)


if __name__ == '__main__':
    unittest.main()
