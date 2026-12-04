"""Real complete-file and filesystem refusals for the explicit environment tuple."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import stat
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
fixture_path = ROOT / 'tests/hia_native/test_native_prepare.py'
fixture = types.ModuleType('retained_preparation_fixture')
fixture.__file__ = str(fixture_path)
exec(compile(fixture_path.read_bytes(), str(fixture_path), 'exec'), fixture.__dict__)
prepare = fixture.prepare


class EnvironmentSourceControls(unittest.TestCase):
    def setUp(self):
        fixture.HistoricalInputControls.setUp(self)
        self.names = prepare.ENVIRONMENT_PRODUCT_FILES
        self.relation = json.loads((ROOT / prepare.ENVIRONMENT_PRODUCT_MAP).read_bytes())
        helpers = json.loads((ROOT / prepare.HELPER_PRODUCT_MAP).read_bytes())
        for name in (prepare.ENVIRONMENT_PRODUCT_MAP, *self.names, *helpers['files'], *prepare.MAIN_PRODUCT_FILES):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        self.new = {name: (self.source / name).read_bytes() for name in self.names}
        self.old, self.admission = prepare.historical_environment_inputs(self.source)

    def set_tuple(self, selected):
        for name in self.names:
            raw = self.new[name] if name in selected else self.old[name]
            path = self.source / name
            if raw is None:
                if path.exists():
                    path.unlink()
            else:
                path.write_bytes(raw)
                path.chmod(0o644)

    def assert_refused(self):
        with self.assertRaises(ValueError):
            prepare.historical_environment_inputs(self.source)

    def test_current_complete_inverse_and_forward_have_separate_physical_identity(self):
        self.assertEqual(set(self.old), set(self.names))
        self.assertIsNone(self.old[prepare.ENVIRONMENT_ADDED_FILE])
        self.assertEqual(self.admission['source_profile'], 'current-8ae0d76')
        self.assertEqual(self.admission['current_product_source_commit'], prepare.ENVIRONMENT_CURRENT_COMMIT)
        self.assertEqual(self.admission['historical_input_commit'], prepare.ENVIRONMENT_PREVIOUS_COMMIT)
        for name, raw in self.old.items():
            if raw is None:
                self.assertEqual(self.admission['historical_input_files'][name], {'absent': True})
                self.assertNotEqual(self.admission['current_files'][name], {'absent': True})
            else:
                self.assertEqual({**prepare.pin(raw), 'mode': 0o644}, self.relation['files'][name]['historical_input'])
            self.assertEqual((self.source / name).read_bytes(), self.new[name])
        for key in ('current_product_qualified', 'current_workflow_qualified', 'historical_pass_relabelled', 'production_activated'):
            self.assertIs(self.admission[key], False)

    def test_retained_nine_files_and_true_absence_are_distinct_exact_profile(self):
        self.set_tuple(set())
        old, admission = prepare.historical_environment_inputs(self.source)
        self.assertEqual(old, self.old)
        self.assertEqual(admission['source_profile'], 'retained-0a7727e')
        self.assertEqual(admission['current_files'][prepare.ENVIRONMENT_ADDED_FILE], {'absent': True})
        parent = admission['physical_input_custody'][prepare.ENVIRONMENT_ADDED_FILE]
        self.assertIsNone(parent['file'])
        self.assertNotIn(Path(prepare.ENVIRONMENT_ADDED_FILE).name, parent['parents'][-1]['names'])

    def test_every_one_of_1022_partial_source_tuples_is_refused(self):
        self.set_tuple(set())
        previous = 0
        checked = 0
        for number in range(1, 1 << len(self.names)):
            selected = number ^ (number >> 1)
            delta = previous ^ selected
            index = delta.bit_length() - 1
            name = self.names[index]
            path = self.source / name
            raw = self.new[name] if selected & (1 << index) else self.old[name]
            if raw is None:
                path.unlink()
            else:
                path.write_bytes(raw)
                path.chmod(0o644)
            previous = selected
            if selected == (1 << len(self.names)) - 1:
                continue
            self.assert_refused()
            checked += 1
        self.assertEqual(checked, 1022)

    def test_added_missing_and_empty_are_not_the_current_file(self):
        path = self.source / prepare.ENVIRONMENT_ADDED_FILE
        path.unlink()
        self.assert_refused()
        path.write_bytes(b'')
        self.assert_refused()

    def test_empty_added_file_cannot_stand_for_historical_absence(self):
        self.set_tuple(set())
        path = self.source / prepare.ENVIRONMENT_ADDED_FILE
        path.write_bytes(b'')
        self.assert_refused()

    def test_every_unknown_complete_source_is_refused(self):
        for name in self.names:
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.new[name] + b'\n// unreviewed whole source\n')
                self.assert_refused()
                path.write_bytes(self.new[name])

    def test_each_file_mode_is_part_of_the_complete_tuple(self):
        for name in self.names:
            with self.subTest(name=name):
                path = self.source / name
                path.chmod(0o600)
                self.assert_refused()
                path.chmod(0o644)

    def test_each_file_symbolic_link_is_refused(self):
        alternate = self.base / 'redirected'
        for name in self.names:
            with self.subTest(name=name):
                path = self.source / name
                alternate.write_bytes(self.new[name])
                path.unlink()
                path.symlink_to(alternate)
                self.assert_refused()
                path.unlink()
                path.write_bytes(self.new[name])

    def test_parent_directory_symbolic_link_is_refused(self):
        path = self.source / 'src/mcp/runtime'
        alternate = self.base / 'redirected-runtime'
        path.rename(alternate)
        path.symlink_to(alternate, target_is_directory=True)
        self.assert_refused()

    def test_self_described_relation_cannot_admit_changed_source(self):
        name = 'src/mcp/runtime/jobs.rs'
        path = self.source / name
        changed = self.new[name] + b'\n// invented current revision\n'
        path.write_bytes(changed)
        relation = json.loads((self.source / prepare.ENVIRONMENT_PRODUCT_MAP).read_bytes())
        relation['files'][name]['current'] = {**prepare.pin(changed), 'mode': 0o644}
        relation['files'][name]['edits'] = [{'historical': self.old[name].decode(), 'current': changed.decode(), 'count': 1}]
        (self.source / prepare.ENVIRONMENT_PRODUCT_MAP).write_text(json.dumps(relation))
        with self.assertRaisesRegex(ValueError, 'complete frozen explicit-environment input relation'):
            prepare.historical_environment_inputs(self.source)

    def test_relation_scope_and_mode_tampering_are_refused(self):
        path = self.source / prepare.ENVIRONMENT_PRODUCT_MAP
        raw = path.read_bytes()
        relation = json.loads(raw)
        relation['current_product_qualified'] = True
        path.write_text(json.dumps(relation))
        self.assert_refused()
        path.write_bytes(raw)
        path.chmod(0o400)
        self.assert_refused()

    def mutate_after_capture(self, mutation):
        original = prepare._environment_capture
        count = 0
        def captured(source):
            nonlocal count
            result = original(source)
            count += 1
            if count == 1:
                mutation()
            return result
        with mock.patch.object(prepare, '_environment_capture', side_effect=captured):
            with self.assertRaisesRegex(ValueError, 'terminal readback'):
                prepare.historical_environment_inputs(self.source)

    def test_same_bytes_file_replacement_after_capture_is_refused(self):
        path = self.source / self.names[0]
        def mutate():
            alternate = path.with_name(path.name + '.replacement')
            alternate.write_bytes(path.read_bytes())
            alternate.chmod(path.stat().st_mode & 0o7777)
            os.replace(alternate, path)
        self.mutate_after_capture(mutate)

    def test_same_bytes_relation_replacement_after_capture_is_refused(self):
        path = self.source / prepare.ENVIRONMENT_PRODUCT_MAP
        def mutate():
            alternate = path.with_name(path.name + '.replacement')
            alternate.write_bytes(path.read_bytes())
            alternate.chmod(0o644)
            os.replace(alternate, path)
        self.mutate_after_capture(mutate)

    def test_write_restore_and_restored_mtime_do_not_hide_aba(self):
        path = self.source / self.names[0]
        raw, before = path.read_bytes(), path.stat()
        def mutate():
            path.write_bytes(raw + b'changed')
            path.write_bytes(raw)
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.mutate_after_capture(mutate)

    def test_directory_rename_aba_is_refused(self):
        path = self.source / 'src/mcp/runtime'
        alternate = self.source / 'src/mcp/runtime-other'
        def mutate():
            path.rename(alternate)
            alternate.rename(path)
        self.mutate_after_capture(mutate)

    def test_added_absence_create_delete_aba_is_refused(self):
        self.set_tuple(set())
        path = self.source / prepare.ENVIRONMENT_ADDED_FILE
        def mutate():
            path.write_bytes(b'not empty-as-absence')
            path.unlink()
        self.mutate_after_capture(mutate)

    def test_added_absence_capture_refuses_new_directory_member(self):
        self.set_tuple(set())
        path = self.source / 'src/mcp/runtime/new-unbound.rs'
        self.mutate_after_capture(lambda: path.write_bytes(b'new member'))

    def test_missing_relation_cannot_fall_back_through_any_current_file(self):
        (self.source / prepare.ENVIRONMENT_PRODUCT_MAP).unlink()
        for selected in self.names:
            with self.subTest(selected=selected):
                self.set_tuple({selected})
                with self.assertRaisesRegex(ValueError, 'missing its complete relation'):
                    prepare._environment_inputs_for_mapping(self.source)

    def test_current_helper_and_main_require_the_entire_new_tuple(self):
        path = self.source / 'src/mcp/runtime/operator.rs'
        path.write_bytes(self.old['src/mcp/runtime/operator.rs'])
        for operation in (prepare.historical_products, prepare.historical_main_composition):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, 'complete ten-file relation'):
                    operation(self.source)

    def test_missing_relation_and_mutated_new_auxiliary_file_cannot_use_old_domain(self):
        (self.source / prepare.ENVIRONMENT_PRODUCT_MAP).unlink()
        self.set_tuple(set())
        for name in self.names:
            if name in (prepare.ENVIRONMENT_ADDED_FILE, 'src/mcp/runtime/jobs.rs',
                        'src/mcp/hia_provider.rs', 'src/mcp/hia_provider_tests.rs'):
                continue
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.new[name] + b'\n// not an exact new or old pin\n')
                with self.assertRaisesRegex(ValueError, 'unreviewed source cannot use the original domain'):
                    prepare._environment_inputs_for_mapping(self.source)
                path.write_bytes(self.old[name])

    def test_full_normalization_keeps_current_sources_and_removes_only_added_preimage(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(receipt['schema'], 'hepta.runtime.native-preparation-source-map.v7')
        self.assertEqual(receipt['explicit_environment_input_relation']['source_profile'], 'current-8ae0d76')
        self.assertFalse((output / prepare.ENVIRONMENT_ADDED_FILE).exists())
        product = receipt['product_input_relation']
        main = receipt['main_composition_input_relation']
        self.assertEqual(product['source_pair'], 'frozen-current-9d6f0f2')
        self.assertEqual(main['source_pair'], 'current-b304384')
        self.assertNotEqual(product['physical_current_files']['src/mcp/runtime/jobs.rs'],
                            product['composition_input_files']['src/mcp/runtime/jobs.rs'])
        self.assertNotEqual(main['physical_current_files']['src/mcp/hia_provider.rs'],
                            main['composition_input_files']['src/mcp/hia_provider.rs'])
        for name, row in product['historical_input_files'].items():
            self.assertEqual({**prepare.pin((output / name).read_bytes()), 'mode': 0o644}, row)
        for name, row in main['historical_input_files'].items():
            self.assertEqual({**prepare.pin((output / name).read_bytes()), 'mode': 0o644}, row)
        self.assertIs(receipt['native_or_rust_executed'], False)

    def test_retained_exact_profile_still_replays_both_original_inverse_layers(self):
        self.set_tuple(set())
        output, evidence = self.base / 'retained', self.base / 'mapping'
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(receipt['explicit_environment_input_relation']['source_profile'], 'retained-0a7727e')
        self.assertEqual(receipt['product_input_relation']['source_pair'], 'frozen-current-9d6f0f2')
        self.assertEqual(receipt['main_composition_input_relation']['source_pair'], 'current-b304384')
        self.assertFalse((output / prepare.ENVIRONMENT_ADDED_FILE).exists())

    def test_restored_added_file_or_empty_substitute_is_refused(self):
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        prepare.normalize_source(self.source, output, evidence)
        path = output / prepare.ENVIRONMENT_ADDED_FILE
        for raw in (b'', self.new[prepare.ENVIRONMENT_ADDED_FILE]):
            with self.subTest(bytes=len(raw)):
                path.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, 'complete inventory changed'):
                    prepare.verify_source_map(self.source, output, evidence)
                path.unlink()

    def test_schema_downgrade_and_environment_receipt_relabelling_are_refused(self):
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / 'source-map.json'
        raw = path.read_bytes()
        for mutation in ('schema', 'profile', 'claim', 'delete'):
            with self.subTest(mutation=mutation):
                receipt = json.loads(raw)
                if mutation == 'schema':
                    receipt['schema'] = 'hepta.runtime.native-preparation-source-map.v6'
                elif mutation == 'profile':
                    receipt['explicit_environment_input_relation']['source_profile'] = 'retained-0a7727e'
                elif mutation == 'claim':
                    receipt['explicit_environment_input_relation']['current_product_qualified'] = True
                else:
                    del receipt['explicit_environment_input_relation']
                path.write_text(json.dumps(receipt))
                with self.assertRaises(ValueError):
                    prepare.verify_source_map(self.source, output, evidence)
                path.write_bytes(raw)

    def test_same_bytes_current_replacement_after_mapping_invalidates_receipt(self):
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        prepare.normalize_source(self.source, output, evidence)
        path = self.source / 'src/mcp/runtime/operator.rs'
        alternate = self.base / 'same-source-bytes'
        alternate.write_bytes(path.read_bytes())
        alternate.chmod(0o644)
        os.replace(alternate, path)
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)

    def test_original_test_method_bodies_have_no_changes(self):
        import ast
        source = fixture_path.read_text()
        methods = {node.name: ast.get_source_segment(source, node)
                   for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')}
        canonical = json.dumps(methods, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(len(methods), 55)
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), ORIGINAL_TEST_METHODS_SHA256)


ORIGINAL_TEST_METHODS_SHA256 = 'd7eb15cb4bbd5c4cf731bb6fea094fb6c4d796bcd4d54496ec28178ece247f0e'

if __name__ == '__main__':
    unittest.main()
