# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""G3 helper source controls; compiler observations are explicitly synthetic."""
import ast
import copy
import json
from pathlib import Path
import sys
import shutil
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_current_member_compiler as current
import public_current_service_helper_g3 as helper
import public_current_service_helper_images_g3 as images
import public_hia_service_build as dispatch
import test_hia_current_paired_audit as controls
import test_hia_current_service_helper_images as previous
sys.path.insert(0, str(ROOT / 'authoring/current_service_helper_g3'))
import test_build_legacy_baseline as raw_controls
import qualify_service_helper_images_g3 as qualifier


class G3HelperControls(unittest.TestCase):
    def fixture(self, stage_name="actor"):
        f = controls.PairedCustodyControls()
        f.setUp()
        self.addCleanup(f.doCleanups)
        owner = f.owner
        owner.runtime = f.root / 'runtime'
        owner.runtime.mkdir(exist_ok=True)
        owner.runtime_tuple = {'commit': 'a' * 40, 'tree': 'b' * 40}
        owner.binding = {'sources': {}}
        names = {*helper.CURRENT_INPUTS, helper.RELATION, helper.ACTOR, helper.HELPER,
                 helper.POLICY, helper.OBSERVATION, helper.EXECUTOR, *helper.COPIES, *helper.OTHER_INPUTS}
        for name in names:
            raw = (ROOT / name).read_bytes()
            f.put(owner.runtime / name, raw)
            owner.binding['sources'][name] = current.pin(raw)
        # Complete synthetic driver custody has the same shape as CurrentG3.
        # All original test methods below retain their assertions unchanged.
        driver_root = owner.runtime / 'scripts/service_current_g3'
        files = {}
        for name in sorted(images.DRIVER_NAMES):
            relative = 'service_current_g3/' + name
            raw = (ROOT / 'scripts' / relative).read_bytes()
            path = f.put(driver_root / name, raw)
            owner._core.adapters[relative] = controls.service_g3.PhysicalFile(path, current.read)
            owner.binding['sources']['scripts/' + relative] = current.pin(raw)
            files[name] = current.pin(raw)
        owner._core.driver_root = driver_root
        owner._core.context.driver_pins = current.encode(
            {'schema': images.DRIVER_MAP_SCHEMA, 'root': str(driver_root), 'files': files})
        f.outer_custody['driver_source_map'] = current.pin(owner._core.context.driver_pins)
        f.outer_custody['adapters'].update({name: captured.record()
            for name, captured in owner._core.adapters.items()})
        f.outer_descriptor = f.write_custody(f.outer, f.outer_custody)
        owner.bootstrap.return_value = f.outer_descriptor
        owner._core.authority, owner._core.cold = f.outer_custody, f.cold
        owner._core.baseline = f.root / 'baseline'
        owner._core.generations = f.root / 'generations'
        owner._core.profile_path = owner.runtime / 'native/current_hia_compiler_control.json'
        owner.hepta, owner.expected_runtime = f.hepta, owner.runtime_tuple
        owner.identity = {**f.source, 'admission': f.outer_descriptor['pin'],
            'compiler_custody_sha256': f.outer_descriptor['pin']['sha256'], 'mode': current.CURRENT_MODE}
        for name in images.SOURCE_NAMES:
            raw = ('controlled helper source: ' + name + '\n').encode()
            f.put(owner.runtime / name, raw)
            owner.binding['sources'][name] = current.pin(raw)
        owner.binding_raw = current.encode(owner.binding)
        f.captured = {name: (owner.runtime / name).read_bytes() for name in names}
        f.area = f.root / 'qualification'
        f.area.mkdir()
        f.stage_name = stage_name
        f.construction = f.area / (stage_name + '-compiler')
        f.construction.mkdir()
        f.inner_custody = f.add_slot(f.outer_custody, f.construction)
        f.update_inner()
        return f

    def stage(self, stage_name="actor"):
        f = self.fixture(stage_name)
        gate = f.gate()
        records, members = {}, {}
        layout = images.ACTOR_LAYOUT if stage_name == 'actor' else images.HELPER_LAYOUT
        for label, stem in layout.items():
            name = ('service-probe-' if stage_name == 'actor' else 'service-status-') + label
            source = (f.owner.runtime / 'native' / (stem + '.hepta')).read_bytes()
            image = ('controlled image: ' + label).encode()
            folder = f.construction / 'modules-build' / name
            original = f.cold_fixture(gate, folder, image, source)
            public_root = f.construction / 'public-members' / name
            path = f.put(public_root / 'current-public.manifest.json', current.encode(original))
            f.put(public_root / original['source'], source)
            f.put(public_root / original['image'], image)
            record = {'schema': 'hepta.runtime.current-public-member.v2', 'name': name,
                'runtime_source': f.owner.runtime_tuple, 'compiler_dependency': f.service['compiler_dependency'],
                'original_native_manifest': f.record(folder / 'manifest.json'), 'public_manifest': f.record(path),
                'original_build_receipt': current.pin((folder / 'build.json').read_bytes()),
                'original_build_receipt_path': str(folder / 'build.json'),
                'source': current.pin(source), 'image': current.pin(image), 'buffer_profile': 'history.v1',
                'native_compilation_executed': True, 'native_behavior_executed': False,
                'complete_original_producer_directory_preserved': True,
                'all_seven_original_profiles_preserved': True,
                'complete_original_compilation_manifest_inverse_exact': True,
                'public_behavior_qualified': False, 'whole_public_graph_current': False,
                'producer_admission': current.admit_current_manifest(original, gate.descriptor,
                    f.owner.expected_hepta, f.owner._core.sources)}
            f.put(public_root / 'CURRENT_PUBLIC_MEMBER.json', current.encode(record))
            records[str(path)] = record
            members[label] = {'source': current.pin(source), 'image': current.pin(image),
                              'manifest': current.pin(path.read_bytes())}
            f.put(f.area / stage_name / (label + '.bin'), image)
        filename = 'service-probe-actor.so' if stage_name == 'actor' else 'service-status-helper'
        library = f.put(f.area / stage_name / filename, b'controlled linked artifact')
        build = {'members': members, ('library' if stage_name == 'actor' else 'helper'): current.pin(library.read_bytes())}
        f.put(f.area / stage_name / 'BUILD.json', current.encode(build))
        f.stage = {'schema': 'hepta.runtime.current-helper-candidate-stage.v2',
            'status': 'CURRENT_CANDIDATE_NATIVE_PASS', 'stage': stage_name,
            'compiler': images.compiler_identity(f.owner), 'runtime_source': f.owner.runtime_tuple,
            'source_binding': current.pin(f.owner.binding_raw),
            'source_inputs': {name: current.pin(raw) for name, raw in f.captured.items()},
            'compiler_custody': f.service['compiler_custody'],
            'compiler_mode': current.CURRENT_MODE,
            'compiler_custody_sha256': f.service['compiler_custody']['pin']['sha256'],
            'compiler_dependency': f.service['compiler_dependency'], 'native_manifests': records,
            'fresh_module_compiles': len(layout), 'build': build}
        if stage_name == 'helper':
            raw = raw_controls.RawControls()
            raw.setUp()
            self.addCleanup(raw.tearDown)
            for path in raw.p.rglob('*'):
                if path.is_file() and path.name != 'service-status-helper':
                    destination = f.area / stage_name / path.relative_to(raw.p)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, destination)
            results = {key: json.loads((f.area / stage_name / key / 'RESULT.json').read_bytes())
                       for key in ('policy', 'observation', 'actual')}
            results['actual']['pins']['helper'] = current.pin(library.read_bytes())['sha256']
            results['policy'].update(command_manifest=members['command']['manifest']['sha256'],
                                     controller_manifest=members['controller']['manifest']['sha256'])
            results['observation'].update(manifest_sha256=members['observation']['manifest']['sha256'],
                native_image_sha256=members['observation']['image']['sha256'],
                source_sha256=members['observation']['source']['sha256'])
            f.stage['qualifications'] = {}
            for key, value in results.items():
                path = f.put(f.area / stage_name / key / 'RESULT.json', current.encode(value))
                f.stage['qualifications'][key] = {**f.record(path), 'result': value}
        self.save_stage(f)
        return f

    @staticmethod
    def save_stage(f):
        (f.area / (f.stage_name + '.candidate-stage.json')).write_bytes(current.encode(f.stage))

    def test_original_guards_and_two_600s_deadlines(self):
        for name in (helper.ACTOR, helper.HELPER, helper.POLICY, helper.OBSERVATION):
            source, _ = helper.derive(ROOT, name)
            for kind in (ast.Assert, ast.Raise):
                self.assertEqual(helper.guard_nodes(source, kind), helper.guard_nodes((ROOT / name).read_bytes(), kind))
        for name in (helper.SELF, 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py'):
            calls = [n for n in ast.walk(ast.parse((ROOT / name).read_bytes()))
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'execute']
            self.assertEqual([n.args[-1].value for n in calls], [600, 600])
        self.assertEqual(images.qualifications(previous.valid_results()),
                         previous.images.qualifications(previous.valid_results()))

    def test_exact_g3_directories_are_forwarded(self):
        f = self.fixture()
        words = helper.options(f.owner)
        options = dict(zip(words[::2], words[1::2]))
        self.assertEqual(options['--g3-baseline'], str(f.owner._core.baseline))
        self.assertEqual(options['--g3-generations'], str(f.owner._core.generations))
        self.assertEqual(options['--expected-runtime-commit'], f.owner.runtime_tuple['commit'])

    def test_cached_adapter_and_driver_substitutes_are_not_executed(self):
        f = self.fixture()
        fake = types.SimpleNamespace(load_profile=mock.Mock(side_effect=AssertionError('cache executed')))
        with mock.patch.dict(sys.modules, {'public_current_service_helper_images_g3': fake}):
            self.assertEqual(helper.image_owner(f.owner).SELF, images.SELF)
        with mock.patch.dict(sys.modules, {'public_current_service_helper_g3': fake}):
            selected = dispatch.selected_service_helper(f.owner.runtime, f.owner)
            self.assertEqual(selected.SELF, helper.SELF)
            owner = selected.image_owner(f.owner)
            self.assertEqual(owner.helper.SELF, helper.SELF)
            self.assertEqual(owner.compiler_identity(f.owner), images.compiler_identity(f.owner))
        fake.load_profile.assert_not_called()

    def test_candidate_author_executes_captured_helper_without_cached_module(self):
        f = self.fixture()
        fake = types.SimpleNamespace(read=mock.Mock(side_effect=AssertionError('cached helper executed')))
        identity = {'files': {images.SELF: current.pin((f.owner.runtime / images.SELF).read_bytes())}}
        with mock.patch.object(qualifier, 'producer', return_value=(f.owner.runtime, identity)):
            with mock.patch.dict(sys.modules, {'public_current_service_helper_g3': fake}):
                root, selected, owner, observed = qualifier.load(types.SimpleNamespace(runtime=f.owner.runtime))
        self.assertEqual(root, f.owner.runtime)
        self.assertEqual(observed, identity)
        self.assertEqual(selected.SELF, helper.SELF)
        self.assertIs(owner.helper, selected)
        fake.read.assert_not_called()

    def test_unbound_source_refuses_before_execution(self):
        f = self.fixture()
        (f.owner.runtime / images.SELF).write_bytes(b"raise AssertionError('unbound execution')\n")
        with self.assertRaisesRegex(ValueError, 'executable source is not bound'):
            helper.image_owner(f.owner)

    def test_noncurrent_owner_cannot_enter_g3_dispatch(self):
        owner = types.SimpleNamespace(_v2=True, _recheck=mock.Mock())
        with self.assertRaisesRegex(ValueError, 'admitted G3 compiler'):
            dispatch.selected_service_helper(ROOT, owner)
        owner._recheck.assert_not_called()

    def test_full_lineage_changes_change_immutable_identity(self):
        f = self.fixture()
        original = images.compiler_identity(f.owner)
        for key in ('owners', 'adapters', 'original_owned_process_budgets', 'source_map'):
            with self.subTest(key=key):
                custody = copy.deepcopy(f.outer_custody)
                custody[key] = {'changed': True}
                descriptor = f.write_custody(f.outer, custody)
                f.owner._core.authority = custody
                f.owner.bootstrap.return_value = descriptor
                f.owner.identity = {**f.source, 'admission': descriptor['pin'],
                    'compiler_custody_sha256': descriptor['pin']['sha256'], 'mode': current.CURRENT_MODE}
                self.assertNotEqual(images.compiler_identity(f.owner), original)

    def test_separate_slot_producers_have_same_complete_content_identity(self):
        f = self.fixture()
        original = images.compiler_identity(f.owner)
        f.owner._core.authority = f.inner_custody
        f.owner.bootstrap.return_value = f.service['compiler_custody']
        f.owner.identity = f.service['compiler_dependency']
        self.assertNotEqual(f.outer_descriptor, f.service['compiler_custody'])
        self.assertEqual(images.compiler_identity(f.owner), original)

    def test_all_five_original_b3_producers_are_reread(self):
        f = self.stage()
        result = images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured).recheck()
        self.assertEqual(set(result['images']), set(images.ACTOR_LAYOUT))
        self.assertTrue(result['complete_original_producers_readmitted'])
        self.assertEqual(result['new_native_calls'], 0)
        f.owner._core.admission.admit_bridge.assert_not_called()

    def test_changed_full_output_refuses_with_unchanged_public_copy(self):
        f = self.stage()
        row = next(iter(f.stage['native_manifests'].values()))
        output = Path(row['original_native_manifest']['path']).parent / 'module.output.bin'
        raw = bytearray(output.read_bytes()); raw[-1] ^= 1; output.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'child output or status'):
            images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)

    def test_foreign_child_lineage_refuses_matching_stage_summary(self):
        f = self.stage()
        f.inner_custody['owners']['graph'] = {'foreign': True}
        f.update_inner()
        f.stage['compiler_custody'] = f.service['compiler_custody']
        f.stage['compiler_custody_sha256'] = f.service['compiler_custody']['pin']['sha256']
        f.stage['compiler_dependency'] = f.service['compiler_dependency']
        self.save_stage(f)
        with self.assertRaisesRegex(ValueError, 'lineages differ'):
            images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)

    def test_missing_member_and_single_image_identity_refuse(self):
        for change in ('member', 'single'):
            with self.subTest(change=change):
                f = self.stage()
                if change == 'member':
                    f.stage['native_manifests'].pop(next(iter(f.stage['native_manifests'])))
                else:
                    f.stage['compiler_image_sha256'] = 'e' * 64
                self.save_stage(f)
                with self.assertRaisesRegex(ValueError, 'image domain differs|compiler lineage differs'):
                    images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)

    def test_complete_stage_file_is_reread(self):
        f = self.stage()
        f.stage['fresh_module_compiles'] = 4
        with self.assertRaisesRegex(ValueError, 'stage receipt changed'):
            images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)


    def test_admitted_child_remains_captured_until_terminal_publication(self):
        f = self.stage()
        admitted = images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)
        record = next(iter(f.stage['native_manifests'].values()))
        Path(record['original_build_receipt_path']).write_bytes(b'changed after initial admission')
        with self.assertRaises(ValueError):
            admitted.recheck()

    def test_complete_original_build_and_staged_images_are_physically_read(self):
        for name in ('BUILD.json', 'child.bin', 'service-probe-actor.so'):
            with self.subTest(name=name):
                f = self.stage()
                (f.area / 'actor' / name).write_bytes(b'changed physical stage output')
                with self.assertRaises(ValueError):
                    images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)

    def test_complete_source_inputs_cannot_be_omitted_from_stage(self):
        f = self.stage()
        f.stage['source_inputs'].pop(helper.POLICY)
        self.save_stage(f)
        with self.assertRaisesRegex(ValueError, 'stage source inputs differ'):
            images.admit_stage(f.owner, f.area, 'actor', f.stage, candidate=True, captured=f.captured)


    def test_three_helper_producers_and_all_original_raw_rows_are_admitted(self):
        f = self.stage('helper')
        admitted = images.admit_stage(f.owner, f.area, 'helper', f.stage,
                                      candidate=True, captured=f.captured)
        self.assertEqual(set(admitted.recheck()['images']), set(images.HELPER_LAYOUT))
        (f.area / 'helper/actual/case-0.json').write_bytes(b'changed raw differential')
        with self.assertRaises(ValueError):
            admitted.recheck()

    def test_updated_raw_pin_cannot_hide_a_missing_original_case(self):
        f = self.stage('helper')
        row = f.stage['qualifications']['policy']
        row['result']['cases'] = 327
        path = Path(row['path'])
        path.write_bytes(current.encode(row['result']))
        row.update(current.pin(path.read_bytes()))
        self.save_stage(f)
        with self.assertRaisesRegex(ValueError, 'all 328 original'):
            images.admit_stage(f.owner, f.area, 'helper', f.stage, candidate=True, captured=f.captured)

    def test_raw_results_must_reference_the_actual_admitted_manifests(self):
        f = self.stage('helper')
        row = f.stage['qualifications']['observation']
        row['result']['manifest_sha256'] = 'f' * 64
        path = Path(row['path'])
        path.write_bytes(current.encode(row['result']))
        row.update(current.pin(path.read_bytes()))
        self.save_stage(f)
        with self.assertRaisesRegex(ValueError, 'another admitted image'):
            images.admit_stage(f.owner, f.area, 'helper', f.stage, candidate=True, captured=f.captured)

    def test_raw_changes_after_semantic_validation_are_refused(self):
        for change in ('same_size_edit', 'unexpected_file'):
            with self.subTest(change=change):
                f = self.stage('helper')
                bound = helper.bound_module

                def module(compiler, name):
                    value = bound(compiler, name)
                    if name == helper.RAW_QUALIFIER:
                        validate = value.validate_qualifications

                        def changed_after_validation(*args, **kwargs):
                            result = validate(*args, **kwargs)
                            if change == 'same_size_edit':
                                path = f.area / 'helper/actual/case-0.json'
                                raw = path.read_bytes()
                                edited = raw.replace(b'"case": "0"', b'"case": "9"', 1)
                                self.assertNotEqual(edited, raw)
                                self.assertEqual(len(edited), len(raw))
                                path.write_bytes(edited)
                            else:
                                (f.area / 'helper/unexpected.json').write_bytes(b'{}\n')
                            return result

                        value.validate_qualifications = changed_after_validation
                    return value

                with mock.patch.object(helper, 'bound_module', side_effect=module):
                    with self.assertRaises(ValueError):
                        images.admit_stage(f.owner, f.area, 'helper', f.stage,
                                           candidate=True, captured=f.captured)


if __name__ == '__main__':
    unittest.main()
