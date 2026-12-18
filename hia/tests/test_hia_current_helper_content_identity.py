# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source controls for a location-independent helper content identity.

The native producers are explicitly synthetic. These tests exercise the actual
profile reader and actual physical source captures, without invoking HIA code.
"""
import ast
import copy
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'tests')]
import public_current_member_compiler as current
import public_current_service_helper_images_g3 as images
import test_hia_current_service_helper_g3 as original

AUTHOR = ROOT / 'authoring/current_service_helper_identity_v3'


class HelperContentIdentityControls(unittest.TestCase):
    def fixture(self):
        control = original.G3HelperControls()
        self.addCleanup(control.doCleanups)
        return control.fixture()

    def replace_map(self, fixture, document=None, *, raw=None):
        core = fixture.owner._core
        raw = current.encode(document) if raw is None else raw
        core.context.driver_pins = raw
        fixture.outer_custody['driver_source_map'] = current.pin(raw)
        descriptor = fixture.write_custody(fixture.outer, fixture.outer_custody)
        fixture.owner.bootstrap.return_value = descriptor
        fixture.owner.identity = {**fixture.source, 'admission': descriptor['pin'],
            'compiler_custody_sha256': descriptor['pin']['sha256'], 'mode': current.CURRENT_MODE}

    def test_distinct_actual_checkouts_have_equal_complete_content_identity(self):
        left, right = self.fixture(), self.fixture()
        self.assertNotEqual(left.owner.runtime, right.owner.runtime)
        self.assertNotEqual(left.outer_custody['driver_source_map'], right.outer_custody['driver_source_map'])
        self.assertEqual(images.compiler_identity(left.owner), images.compiler_identity(right.owner))
        self.assertEqual(images.compiler_identity(left.owner)['schema'], images.LINEAGE_SCHEMA)

    def test_original_driver_map_pin_cannot_be_replaced_by_same_summary(self):
        fixture = self.fixture()
        fixture.owner._core.context.driver_pins += b' '
        with self.assertRaisesRegex(ValueError, 'original driver source map pin differs'):
            images.compiler_identity(fixture.owner)

    def test_foreign_root_is_rejected_even_with_exact_four_sources(self):
        fixture = self.fixture()
        document = json.loads(fixture.owner._core.context.driver_pins)
        document['root'] = str(fixture.owner.runtime)
        self.replace_map(fixture, document)
        with self.assertRaisesRegex(ValueError, 'root or schema differs'):
            images.compiler_identity(fixture.owner)

    def test_complete_driver_domain_rejects_missing_and_extra_source(self):
        for mode in ('missing', 'extra'):
            with self.subTest(mode=mode):
                fixture = self.fixture()
                document = json.loads(fixture.owner._core.context.driver_pins)
                if mode == 'missing':
                    document['files'].pop(next(iter(document['files'])))
                else:
                    document['files']['extra.py'] = current.pin(b'extra source')
                self.replace_map(fixture, document)
                with self.assertRaisesRegex(ValueError, 'complete current helper driver source domain'):
                    images.compiler_identity(fixture.owner)

    def test_size_digest_and_boolean_size_are_not_interchangeable(self):
        for field, value in (('bytes', 1), ('bytes', True), ('sha256', '0' * 64)):
            with self.subTest(field=field, value=value):
                fixture = self.fixture()
                document = json.loads(fixture.owner._core.context.driver_pins)
                document['files'][sorted(images.DRIVER_NAMES)[0]][field] = value
                self.replace_map(fixture, document)
                with self.assertRaisesRegex(ValueError, 'captured driver source identity differs'):
                    images.compiler_identity(fixture.owner)

    def test_duplicate_map_keys_are_rejected_before_projection(self):
        fixture = self.fixture()
        raw = fixture.owner._core.context.driver_pins
        self.replace_map(fixture, raw=b'{"root":"duplicate",' + raw[1:])
        with self.assertRaises(ValueError):
            images.compiler_identity(fixture.owner)

    def test_changed_physical_driver_bytes_are_rejected(self):
        fixture = self.fixture()
        captured = fixture.owner._core.adapters['service_current_g3/run_current_consumer.py']
        captured.path.write_bytes(captured.raw + b'\n# changed\n')
        with self.assertRaisesRegex(ValueError, 'retained producer file changed'):
            images.compiler_identity(fixture.owner)

    def test_same_bytes_new_inode_is_rejected(self):
        fixture = self.fixture()
        captured = fixture.owner._core.adapters['service_current_g3/run_current_consumer.py']
        replacement = captured.path.with_suffix('.replacement')
        replacement.write_bytes(captured.raw)
        os.replace(replacement, captured.path)
        self.assertNotEqual(captured.stamp(), captured.identity)
        with self.assertRaisesRegex(ValueError, 'retained producer file changed'):
            images.compiler_identity(fixture.owner)

    def test_capture_cannot_point_to_foreign_same_byte_source(self):
        fixture = self.fixture()
        captured = fixture.owner._core.adapters['service_current_g3/run_current_consumer.py']
        foreign = fixture.put(fixture.root / 'foreign.py', captured.raw)
        captured.path = foreign
        with self.assertRaisesRegex(ValueError, 'captured driver source identity differs'):
            images.compiler_identity(fixture.owner)

    def test_actual_adapter_inventory_cannot_have_a_fifth_driver(self):
        fixture = self.fixture()
        fixture.owner._core.adapters['service_current_g3/extra.py'] = object()
        with self.assertRaisesRegex(ValueError, 'complete current helper driver source domain'):
            images.compiler_identity(fixture.owner)

    def test_late_same_byte_replacement_refuses_after_content_projection(self):
        fixture = self.fixture()
        original_projection = images.driver_source_content
        def project(owner, custody):
            value = original_projection(owner, custody)
            captured = owner._core.adapters['service_current_g3/run_current_consumer.py']
            replacement = captured.path.with_suffix('.late-replacement')
            replacement.write_bytes(captured.raw)
            os.replace(replacement, captured.path)
            return value
        with mock.patch.object(images, 'driver_source_content', side_effect=project):
            with self.assertRaisesRegex(ValueError, 'retained producer file changed'):
                images.compiler_identity(fixture.owner)

    def test_late_original_map_change_refuses_after_content_projection(self):
        fixture = self.fixture()
        original_projection = images.driver_source_content
        def project(owner, custody):
            value = original_projection(owner, custody)
            owner._core.context.driver_pins += b' '
            return value
        with mock.patch.object(images, 'driver_source_content', side_effect=project):
            with self.assertRaisesRegex(ValueError, 'driver source map changed during projection'):
                images.compiler_identity(fixture.owner)

    def test_other_root_fields_remain_in_complete_custody_identity(self):
        fixture = self.fixture()
        before = images.compiler_identity(fixture.owner)
        fixture.outer_custody['source_map'] = {'root': '/different-complete-source-map'}
        self.replace_map(fixture, raw=fixture.owner._core.context.driver_pins)
        self.assertNotEqual(images.compiler_identity(fixture.owner), before)

    def test_original_v2_profile_is_immutable_and_refused_by_new_reader(self):
        fixture = self.fixture()
        name = 'native/current_service_helper_03b2e88c_g3.json'
        raw = (ROOT / name).read_bytes()
        self.assertEqual(current.pin(raw), {'bytes': 17531,
            'sha256': '99d8834e0f1af4c937e4e9825ab96d4ce1be0f3584eb7540ab1ef132970a14b3'})
        fixture.put(fixture.owner.runtime / name, raw)
        fixture.owner.binding['sources'][name] = current.pin(raw)
        with self.assertRaisesRegex(ValueError, 'qualified current helper compiler or scope differs'):
            images.load_profile(fixture.owner.runtime, fixture.owner, name)

    def test_all_twenty_original_test_bodies_are_preserved(self):
        def methods(raw):
            return {node.name: ast.dump(node, include_attributes=False)
                for node in ast.walk(ast.parse(raw))
                if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')}
        before = methods((AUTHOR / 'original/test_hia_current_service_helper_g3.py').read_bytes())
        after = methods((ROOT / 'tests/test_hia_current_service_helper_g3.py').read_bytes())
        self.assertEqual(len(before), 20)
        self.assertEqual(after, before)


if __name__ == '__main__':
    unittest.main()
