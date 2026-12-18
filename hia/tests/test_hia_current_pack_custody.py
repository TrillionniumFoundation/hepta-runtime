# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise original packer refusal with real report custody, no native call."""
import builtins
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
    def source_fixture(self):
        control = controls.CurrentBuildCustodyControls()
        self.addCleanup(control.doCleanups)
        fixture = control.fixture()
        fixture.owner.runtime = fixture.root / 'controlled-runtime'
        path = fixture.owner.runtime / custody.SELF
        path.parent.mkdir(parents=True)
        path.write_bytes(custody.SOURCE_BYTES)
        return fixture, path

    def test_loader_executes_captured_bound_source_despite_cached_substitute(self):
        fixture, path = self.source_fixture()
        cached = types.SimpleNamespace(SOURCE_BYTES=path.read_bytes(),
            compiler_fields=mock.Mock(side_effect=AssertionError('cached code executed')))
        with mock.patch.dict(sys.modules, {'public_current_build_custody': cached}):
            loaded = packing.load_current_custody(fixture.owner)
            fields = loaded.compiler_fields(fixture.owner)
            second = packing.load_current_custody(fixture.owner)
        self.assertIsNot(loaded, cached)
        self.assertIsNot(loaded, second)
        self.assertEqual(loaded.SOURCE_BYTES, path.read_bytes())
        self.assertEqual(fields['compiler_custody'], fixture.metadata['compiler_custody'])
        cached.compiler_fields.assert_not_called()

    def test_unbound_source_refuses_before_execution(self):
        fixture, path = self.source_fixture()
        path.write_bytes(b"raise AssertionError('unbound helper was executed')\n")
        with self.assertRaisesRegex(ValueError, 'executable source is not bound'):
            packing.load_current_custody(fixture.owner)

    def test_noncurrent_owner_refuses_before_source_access(self):
        owner = types.SimpleNamespace(_v2=True, _recheck=mock.Mock())
        with self.assertRaisesRegex(ValueError, 'admitted CurrentPublicCompiler'):
            packing.load_current_custody(owner)
        owner._recheck.assert_not_called()

    def test_self_read_cannot_mask_source_change_after_capture(self):
        fixture, path = self.source_fixture()
        def changed(raw, filename, *args, **kwargs):
            code = builtins.compile(raw, filename, *args, **kwargs)
            path.write_bytes(raw + b'\n# changed after captured compilation\n')
            return code
        with mock.patch.object(packing, 'compile', side_effect=changed, create=True):
            with self.assertRaisesRegex(ValueError, 'captured executable source changed'):
                packing.load_current_custody(fixture.owner)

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
