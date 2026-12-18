# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source controls; synthetic producer bytes are never executed."""
import copy
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_current_member_compiler as current
import public_current_build_custody as custody
import test_hia_current_public_g3 as original_controls


class CurrentBuildCustodyControls(unittest.TestCase):
    def fixture(self, edits=None):
        # Reuse the existing explicitly synthetic producer fixture with the
        # ordinary module identity. Real projection/admission methods still run.
        fixture = original_controls.CurrentPublicG3Controls()
        with mock.patch.object(original_controls, 'current', current):
            fixture.setUp()
            self.addCleanup(fixture.doCleanups)
            owner, _ = fixture.owner()
        owner.identity = {**fixture.source_identity, 'admission': fixture.descriptor['pin'],
            'compiler_custody_sha256': fixture.descriptor['pin']['sha256'], 'mode': current.CURRENT_MODE}
        owner.runtime = ROOT
        owner.binding = {'sources': {custody.SELF: current.pin(custody.SOURCE_BYTES)}}
        owner._core.authority = json.loads(fixture.custody_path.read_bytes())
        build = {'compiler_dependency': owner.identity,
            'producer_receipts': fixture.manifest['producer_receipts'],
            'target_executed': False, 'whole_runtime_replaced': False, **(edits or {})}
        (fixture.producer / 'build.json').write_bytes(current.encode(build))
        before = {path: path.read_bytes() for path in fixture.producer.iterdir()}
        original_custody = fixture.custody_path.read_bytes()

        def recheck():
            if ({path: path.read_bytes() for path in fixture.producer.iterdir()} != before
                    or fixture.custody_path.read_bytes() != original_custody):
                raise ValueError('complete original producer or compiler custody changed')

        owner._core._recheck = recheck
        owner._recheck = recheck
        manifest = owner._compile_admitted('sample', fixture.source_path, fixture.source_raw, 'standard')
        return types.SimpleNamespace(owner=owner, original=fixture.producer, manifest=manifest,
            metadata=fixture.manifest, root=fixture.root, original_bytes=before)

    def test_admission_returns_original_receipt_without_copying_it(self):
        f = self.fixture()
        result = custody.admit_member(f.owner, f.manifest)
        self.assertEqual(result.metadata, f.owner.admit_member(f.manifest))
        self.assertEqual(result.build_receipt, f.original / 'build.json')
        self.assertFalse((f.manifest.parent / 'build.json').exists())
        self.assertEqual({path: path.read_bytes() for path in f.original.iterdir()}, f.original_bytes)
        self.assertEqual(result.custody['original_build_receipt'],
            {'path': str(result.build_receipt), **current.pin(result.build_receipt.read_bytes())})
        for path in (result.build_receipt, f.manifest, ROOT / custody.SELF):
            self.assertIn(path, result.input_paths)

    def test_fabricated_projection_build_file_cannot_replace_original_owner(self):
        f = self.fixture()
        (f.manifest.parent / 'build.json').write_bytes(b'{"invented":true}')
        result = custody.admit_member(f.owner, f.manifest)
        self.assertEqual(result.build_receipt, f.original / 'build.json')
        self.assertNotIn(f.manifest.parent / 'build.json', result.input_paths)

    def test_current_report_reads_complete_custody_without_single_image(self):
        f = self.fixture()
        result = custody.compiler_fields(f.owner)
        self.assertEqual(result['compiler_custody'], f.metadata['compiler_custody'])
        self.assertEqual(result['compiler_mode'], current.CURRENT_MODE)
        self.assertNotIn('compiler_image_sha256', result)
        custody.check_compiler_fields(f.owner, {**result, 'status': 'source control'})

    def test_legacy_fields_keep_exact_previous_shape(self):
        owner = types.SimpleNamespace(compiler_sha256='a' * 64)
        expected = {'compiler_image_sha256': 'a' * 64}
        self.assertEqual(custody.compiler_fields(owner), expected)
        custody.check_compiler_fields(owner, expected)

    def test_duck_typed_owner_refuses_before_reading_descriptor(self):
        owner = types.SimpleNamespace(_v2=True, bootstrap=mock.Mock())
        with self.assertRaisesRegex(ValueError, 'admitted CurrentPublicCompiler'):
            custody.compiler_fields(owner)
        owner.bootstrap.assert_not_called()

    def test_adapter_requires_exact_runtime_source_binding(self):
        f = self.fixture()
        f.owner.binding['sources'][custody.SELF] = current.pin(b'another helper')
        with self.assertRaisesRegex(ValueError, 'admitted Runtime source'):
            custody.compiler_fields(f.owner)

    def test_foreign_source_root_cannot_borrow_imported_adapter(self):
        f = self.fixture()
        f.owner.runtime = f.root
        with self.assertRaisesRegex(ValueError, 'admitted Runtime source'):
            custody.admit_member(f.owner, f.manifest)

    def test_changed_original_build_or_producer_record_is_refused(self):
        for name in ('build.json', 'compilation.json', 'bridge.json'):
            with self.subTest(name=name):
                f = self.fixture()
                (f.original / name).write_bytes(b'changed original producer')
                with self.assertRaisesRegex(ValueError, 'original producer'):
                    custody.admit_member(f.owner, f.manifest)

    def test_changed_public_manifest_or_member_record_is_refused(self):
        for name in ('manifest.json', 'CURRENT_PUBLIC_MEMBER.json'):
            with self.subTest(name=name):
                f = self.fixture()
                path = f.manifest if name == 'manifest.json' else f.manifest.parent / name
                data = json.loads(path.read_bytes())
                data['unexpected_field'] = 'changed'
                path.write_bytes(current.encode(data))
                with self.assertRaises(ValueError):
                    custody.admit_member(f.owner, f.manifest)

    def test_mixed_single_image_and_current_report_fields_refuse(self):
        f = self.fixture()
        report = custody.compiler_fields(f.owner)
        report['compiler_image_sha256'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'compiler custody changed'):
            custody.check_compiler_fields(f.owner, report)

    def test_compiler_tree_and_admission_cannot_change_mid_build(self):
        for key, value in [('tree', 'e' * 40), ('admission', {'bytes': 1, 'sha256': 'e' * 64}),
                           ('compiler_custody_sha256', 'f' * 64), ('mode', 'single-image')]:
            with self.subTest(key=key):
                f = self.fixture()
                f.owner.identity[key] = value
                with self.assertRaisesRegex(ValueError, 'complete source identity'):
                    custody.compiler_fields(f.owner)

    def test_original_receipt_cannot_claim_another_owner_or_execution(self):
        for edits in ({'compiler_dependency': {'commit': 'foreign'}},
                      {'producer_receipts': {}}, {'target_executed': True},
                      {'whole_runtime_replaced': True}):
            with self.subTest(edits=edits):
                f = self.fixture(edits)
                with self.assertRaisesRegex(ValueError, 'complete current producer receipt'):
                    custody.admit_member(f.owner, f.manifest)


if __name__ == '__main__':
    unittest.main()
