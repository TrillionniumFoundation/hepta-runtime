# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and synthetic record controls; these do not execute HIA or an OS target."""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / 'authoring/current_authority_g3'
sys.path.insert(0, str(ROOT / 'scripts'))
import public_current_member_compiler as current


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


driver = load('_os_source_driver_controls', HERE / 'run_os.py')
admission = load('_os_source_packing_controls', HERE / 'os_packing_admission.py')
ORIGINAL = ROOT / 'authoring/current_authority/qualify_os.py'
RETAINED = ROOT / 'tests/hia_native/public_authority_ci/authority-retained'


def function(raw, name):
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == name]
    if len(nodes) != 1:
        raise AssertionError(name)
    return nodes[0]


class OsSourceControls(unittest.TestCase):
    def test_whole_original_inverse_and_all_original_refusals(self):
        raw = ORIGINAL.read_bytes()
        derived, proof = driver.derive(raw)
        restored = derived.decode()
        self.assertEqual(len(proof['edits']), 16)
        for before, after in reversed(proof['edits']):
            self.assertEqual(restored.count(after), 1)
            restored = restored.replace(after, before, 1)
        self.assertEqual(restored.encode(), raw)
        guards = lambda text: [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(text))
                               if isinstance(node, (ast.Assert, ast.Raise))]
        self.assertEqual(guards(raw), guards(derived))
        self.assertIs(proof['native_execution_inferred_from_source'], False)

    def test_original_complete_identity_rebase_and_process_functions_are_exact(self):
        raw = ORIGINAL.read_bytes()
        derived, _ = driver.derive(raw)
        for name in ('author_identity', 'rebase_test', 'execute'):
            with self.subTest(name=name):
                self.assertEqual(ast.dump(function(raw, name), include_attributes=False),
                                 ast.dump(function(derived, name), include_attributes=False))

    def test_original_full_eleven_group_execution_and_result_loop_are_exact(self):
        raw = ORIGINAL.read_bytes()
        derived, _ = driver.derive(raw)
        begin = '        env = {k: v for k, v in os.environ.items()'
        end = '        report["scope"]["original_loader_transport_domain_executed"] = True\n'
        take = lambda text: text[text.index(begin):text.index(end)]
        self.assertEqual(take(raw.decode()), take(derived.decode()))
        self.assertIn('("loader", 5), ("transport", 6)', take(derived.decode()))
        self.assertIn('"expected_failures", "unexpected_successes"', take(derived.decode()))

    def test_two_complete_native_test_programs_only_change_compiler_identity(self):
        raw = ORIGINAL.read_bytes()
        tree = ast.Module(body=[function(raw, 'rebase_test')], type_ignores=[])
        ast.fix_missing_locations(tree)
        namespace = {'ast': ast, 'require': driver.require, 'pin': driver.pin,
                     'OLD_COMMIT': 'd3e2c90173cf733e42b299d0c4274df4b593a12f'}
        exec(compile(tree, str(ORIGINAL), 'exec'), namespace)
        for name, count in (('test_authority_loader_kernel.py', 5), ('test_authority_transport.py', 6)):
            original = (RETAINED / 'tests/hia_native' / name).read_bytes()
            current_raw, proof = namespace['rebase_test'](original, 'a2bc7dd6d479ca667098b83bc4c9fcce87e92580')
            self.assertEqual(current_raw.replace(b'a2bc7dd6d479ca667098b83bc4c9fcce87e92580',
                                                namespace['OLD_COMMIT'].encode()), original)
            methods = [node for node in ast.walk(ast.parse(original))
                       if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')]
            self.assertEqual(len(methods), count)
            self.assertIs(proof['original_inner_and_suite_deadlines_unchanged'], True)

    def test_no_single_image_or_unregistered_compiler_access_remains_in_live_qualifier(self):
        derived, _ = driver.derive(ORIGINAL.read_bytes())
        body = function(derived, 'qualify')
        forbidden = [node for node in ast.walk(body) if isinstance(node, ast.Attribute)
                     and isinstance(node.value, ast.Name) and node.value.id == 'compiler'
                     and node.attr in ('compiler', 'compiler_sha256', '_core', '_loader')]
        self.assertEqual(forbidden, [])
        direct = [node for node in ast.walk(body) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Attribute) and node.func.attr == 'independent_compile']
        self.assertEqual(direct, [])
        owners = [node for node in ast.walk(body) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name) and node.func.id == 'CurrentPublicCompiler']
        self.assertEqual(len(owners), 1)
        self.assertTrue({'g3_baseline', 'g3_generations'} <= {row.arg for row in owners[0].keywords})

    def test_old_packing_constant_is_retained_and_never_globally_reassigned(self):
        raw = ORIGINAL.read_bytes()
        derived, _ = driver.derive(raw)
        take = lambda value: [ast.dump(node, include_attributes=False) for node in ast.parse(value).body
                              if isinstance(node, ast.Assign)
                              and any(isinstance(t, ast.Name) and t.id == 'PACK_REPORT' for t in node.targets)]
        self.assertEqual(len(take(raw)), 1)
        self.assertEqual(take(raw), take(derived))
        self.assertNotIn('PACK_REPORT', {node.id for node in ast.walk(function(derived, 'qualify'))
                                        if isinstance(node, ast.Name)})

    def test_changed_original_or_budget_cannot_be_derived(self):
        raw = ORIGINAL.read_bytes()
        for changed in (raw + b'\n', raw.replace(b'timeout=120', b'timeout=121', 1),
                        raw.replace(b'("loader", 5)', b'("loader", 4)', 1)):
            with self.assertRaisesRegex(ValueError, 'complete original OS qualifier differs'):
                driver.derive(changed)

    def test_cached_module_is_refused_and_failed_own_module_is_removed(self):
        name = '_current_os_cached_control'
        prior = types.ModuleType(name)
        with mock.patch.dict(sys.modules, {name: prior}):
            with self.assertRaisesRegex(ValueError, 'already loaded'):
                driver.captured(name, ORIGINAL, b'raise AssertionError("must not execute")')
            self.assertIs(sys.modules[name], prior)
        with self.assertRaisesRegex(RuntimeError, 'controlled'):
            driver.captured(name, ORIGINAL, b'raise RuntimeError("controlled")')
        self.assertNotIn(name, sys.modules)

    def test_physical_author_reader_refuses_symlinks_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'source'
            path.write_bytes(b'owned input\n')
            self.assertEqual(driver.read(path), b'owned input\n')
            link = Path(folder) / 'link'
            link.symlink_to(path)
            with self.assertRaisesRegex(ValueError, 'canonical'):
                driver.read(link)
            link.unlink()
            os.link(path, link)
            with self.assertRaisesRegex(ValueError, 'canonical'):
                driver.read(path)

    def test_isolated_cli_requires_explicit_packing_and_both_g3_lineages(self):
        outcome = subprocess.run([sys.executable, '-I', '-B', str(HERE / 'run_os.py'), '--help'],
                                 capture_output=True, text=True, timeout=10)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        for name in ('packing-report-bytes', 'packing-report-sha256', 'packing-producer-commit',
                     'g3-baseline', 'g3-generations', 'expected-runtime-tree'):
            self.assertIn('--' + name, outcome.stdout)


class PackingContractControls(unittest.TestCase):
    def setUp(self):
        self.runtime = {'commit': '1' * 40, 'tree': '2' * 40}
        self.producer = '3' * 40
        self.report = {'schema': 'hepta.runtime.current-authority-packing-candidate.v2',
            'status': admission.PACKING_STATUS, 'runtime_source': self.runtime,
            'qualification_author': {'commit': self.producer}, 'compiler_custody': {'synthetic': True},
            'scope': {'candidate_images_qualified': False, 'serial_kernel_body_executed': True,
                'original_native_packer_mutations_executed': True, 'original_cache_tests_executed': False,
                'full_loader_transport_domain_executed': False, 'current_rust_replay_qualified': False,
                'public_route_qualified': False, 'production_activated': False},
            'complete_original_kernel_body_executed': True, 'historical_source_pins_reader_executed': False}
        self.driver = {'schema': 'hepta.runtime.current-authority-g3-driver.v1', 'role': 'packing',
            'status': 'PASS', 'original_qualification_status': admission.PACKING_STATUS,
            'runtime_source': self.runtime, 'compiler_custody': self.report['compiler_custody'],
            'original_gates_reused': True, 'new_default_profile_published': False, 'production_activated': False}

    def check(self, report=None, owner=None, raw=None, expected=None):
        report = self.report if report is None else report
        owner = self.driver if owner is None else owner
        raw = current.encode(report) if raw is None else raw
        expected = current.pin(raw) if expected is None else expected
        admission.complete_result(report, owner, raw, expected, self.runtime, self.producer)

    def test_synthetic_terminal_contract_is_only_a_prerequisite(self):
        self.assertIsNone(self.check())
        self.assertFalse(self.report['scope']['candidate_images_qualified'])
        with self.assertRaisesRegex(ValueError, 'actual admitted current G3 public compiler'):
            admission.PackingAdmission(object(), Path('/unopened'), self.report, current.encode(self.report),
                report_pin=current.pin(current.encode(self.report)), producer_commit=self.producer,
                author=ROOT, support=None, packing=None, replay=None)

    def test_changed_or_observed_only_report_pin_is_refused(self):
        raw = current.encode(self.report)
        for expected in ({'bytes': len(raw) + 1, 'sha256': current.pin(raw)['sha256']},
                         {'bytes': len(raw), 'sha256': '0' * 64},
                         {'bytes': True, 'sha256': current.pin(raw)['sha256']}):
            with self.assertRaisesRegex(ValueError, 'explicit preceding'):
                self.check(expected=expected)
        with self.assertRaisesRegex(ValueError, 'explicit preceding'):
            self.check(raw=raw + b'\n', expected=current.pin(raw))

    def test_failed_partial_wrong_source_or_legacy_report_is_refused(self):
        variants = ({'status': 'INCOMPLETE'}, {'schema': 'hepta.runtime.current-authority-packing-candidate.v1'},
                    {'runtime_source': {'commit': '4' * 40, 'tree': '5' * 40}},
                    {'qualification_author': {'commit': '6' * 40}}, {'compiler_image': {}}, {'error': ''})
        for change in variants:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(report={**self.report, **change})

    def test_scope_promotion_and_integer_boolean_substitution_are_refused(self):
        for name in self.report['scope']:
            value = copy.deepcopy(self.report)
            value['scope'][name] = not value['scope'][name]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'scope'):
                self.check(report=value)
        value = copy.deepcopy(self.report)
        value['scope']['serial_kernel_body_executed'] = 1
        with self.assertRaisesRegex(ValueError, 'scope'):
            self.check(report=value)

    def test_wrong_driver_role_custody_or_terminal_is_refused(self):
        for change in ({'role': 'serial'}, {'status': 'RUNNING'}, {'compiler_custody': {}},
                       {'original_gates_reused': False}, {'new_default_profile_published': True},
                       {'production_activated': True}, {'error': ''}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'driver'):
                self.check(owner={**self.driver, **change})

    def test_duplicate_json_field_is_refused_even_with_its_own_pin(self):
        raw = current.encode(self.report).replace(b'"status": "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"',
            b'"status": "INCOMPLETE", "status": "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"')
        with self.assertRaises(ValueError):
            self.check(raw=raw)


class PackingNativeRecordControls(unittest.TestCase):
    def setUp(self):
        self.counts = admission.original_counts((RETAINED / 'scripts/hia_native_authority_qualification.py').read_bytes())
        active = {'native_packer_calls', 'valid_native_packs', 'capacity_refusals', 'profile_refusals', 'image_pin_refusals'}
        self.kernel = {'status': 'PASS', 'original_rows': 16, 'requests': 12, 'executable_sha256': '4' * 64}
        self.process = {'schema': 'hepta.runtime.current-authority-process.v1', 'label': 'kernel',
            'transport': 'fork-inherited-actual-current-native-owner', 'returncode': 0, 'timed_out': False,
            'timeout_seconds': 60, 'owned_group_cleanup_attempted': True, 'pid': 12, 'pgid': 12, 'parent_pid': 11}
        self.mutations = {'tests_run': 2, 'counts': {name: value if name in active else 0 for name, value in self.counts.items()},
            'all_selected_original_method_asts_exact': True, 'original_cache_test_methods_executed': False}

    def check(self, kernel=None, process=None, mutations=None):
        kernel = self.kernel if kernel is None else kernel
        process = self.process if process is None else process
        mutations = self.mutations if mutations is None else mutations
        report = {'kernel': kernel, 'kernel_process': process, 'mutations': mutations,
                  'executable': {'sha256': '4' * 64}}
        return admission.native_results(report, kernel, process, mutations, self.counts)

    def test_complete_original_count_domain_is_reused(self):
        self.assertIsNone(self.check())
        raw = b'PACKER_COUNTS = {"a": 1}\nPACKER_COUNTS = {"a": 1}\n'
        with self.assertRaisesRegex(ValueError, 'declaration'):
            admission.original_counts(raw)

    def test_original_kernel_domain_and_executable_cannot_change(self):
        for change in ({'original_rows': 15}, {'requests': 11}, {'status': 'INCOMPLETE'},
                       {'executable_sha256': '5' * 64}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'kernel domain'):
                self.check(kernel={**self.kernel, **change})

    def test_original_owned_sixty_second_process_budget_cannot_change(self):
        for change in ({'timeout_seconds': 61}, {'timed_out': True}, {'returncode': -9},
                       {'returncode': False}, {'owned_group_cleanup_attempted': False}, {'pgid': 13}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'sixty-second'):
                self.check(process={**self.process, **change})

    def test_original_mutation_count_and_unexecuted_cache_domain_cannot_change(self):
        for name in self.mutations['counts']:
            value = copy.deepcopy(self.mutations)
            value['counts'][name] += 1
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'mutation domain'):
                self.check(mutations=value)
        for change in ({'tests_run': 1}, {'all_selected_original_method_asts_exact': False},
                       {'original_cache_test_methods_executed': True}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'mutation domain'):
                self.check(mutations={**self.mutations, **change})


class PackingPhysicalRecordControls(unittest.TestCase):
    """Actual temporary bytes; producer replay is explicitly synthetic here."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name) / 'prior'
        self.construction = self.folder / 'compiler'
        self.name = 'current-authority-pack-member-0'
        self.path = self.construction / 'public-members' / self.name / 'current-public.manifest.json'
        self.original_path = self.construction / 'modules-build' / self.name / 'manifest.json'
        self.path.parent.mkdir(parents=True)
        self.original_path.parent.mkdir(parents=True)
        self.runtime = {'commit': '1' * 40, 'tree': '2' * 40}
        self.hepta = {'commit': '3' * 40, 'tree': '4' * 40}
        self.sources = {'synthetic-input': {'bytes': 1, 'sha256': '5' * 64}}
        self.source, self.image = b'synthetic source; never compiled\n', b'synthetic image; never executed\n'
        custody = {'schema': 'hepta.runtime.current-service-compiler-custody.v2',
            'mode': current.CURRENT_MODE, 'source_identity': self.hepta, 'source_manifest': self.sources}
        custody_path = self.construction / 'COMPILER_CUSTODY.json'
        custody_path.write_bytes(current.encode(custody))
        self.descriptor = {'schema': 'hepta.runtime.current-service-compiler-bootstrap.v2',
            'record': str(custody_path), 'pin': current.pin(custody_path.read_bytes())}
        self.dependency = {**self.hepta, 'admission': self.descriptor['pin'],
            'compiler_custody_sha256': self.descriptor['pin']['sha256'], 'mode': current.CURRENT_MODE}
        receipt = self.original_path.parent / 'module.receipt.json'
        receipt.write_bytes(b'{"synthetic_source_control_only":true}\n')
        receipts = {'compilation': {'path': str(receipt), **current.pin(receipt.read_bytes())}}
        self.original = {'schema': 'hepta.runtime.native-module.v2', 'abi': current.ABI,
            'target': 'linux-x86_64', 'qualification': current.CURRENT_QUALIFICATION,
            'standalone': None, 'entry_offset': 0, 'buffer_profile': 'history.v1',
            **dict(zip(current.CAPACITIES, current.BUFFER_PROFILES['history.v1'])),
            'compiler_commit': self.hepta['commit'], 'compiler_custody': self.descriptor,
            'compiler_custody_sha256': self.descriptor['pin']['sha256'], 'producer_path': 'cold-b3',
            'producer_receipts': receipts, 'source': 'source.hepta', 'image': 'module.image.bin',
            'source_sha256': current.pin(self.source)['sha256'], 'image_sha256': current.pin(self.image)['sha256']}
        self.original_path.write_bytes(current.encode(self.original))
        public = current.project_manifest(self.original, 'standard')
        self.path.write_bytes(current.encode(public))
        for folder in (self.path.parent, self.original_path.parent):
            (folder / 'source.hepta').write_bytes(self.source)
            (folder / 'module.image.bin').write_bytes(self.image)
        build_path = self.original_path.parent / 'build.json'
        build_path.write_bytes(current.encode({'compiler_dependency': self.dependency,
            'producer_receipts': receipts, 'target_executed': False, 'whole_runtime_replaced': False}))
        self.record = {'schema': 'hepta.runtime.current-public-member.v2', 'name': self.name,
            'runtime_source': self.runtime, 'compiler_dependency': self.dependency, 'buffer_profile': 'standard',
            'native_compilation_executed': True, 'native_behavior_executed': False,
            'complete_original_producer_directory_preserved': True, 'all_seven_original_profiles_preserved': True,
            'complete_original_compilation_manifest_inverse_exact': True,
            'public_behavior_qualified': False, 'whole_public_graph_current': False,
            'public_manifest': {'path': str(self.path), **current.pin(self.path.read_bytes())},
            'original_native_manifest': {'path': str(self.original_path), **current.pin(self.original_path.read_bytes())},
            'original_build_receipt_path': str(build_path), 'original_build_receipt': current.pin(build_path.read_bytes()),
            'source': current.pin(self.source), 'image': current.pin(self.image),
            'producer_admission': current.admit_current_manifest(self.original, self.descriptor, self.hepta, self.sources)}
        self.save_record()
        self.calls = []

        def readmit(original, image):
            self.assertEqual(original, self.original)
            self.assertEqual(image, self.image)
            self.calls.append('original-producer-readmission')
            return {'synthetic_control_only': True, 'new_native_calls': 0}

        self.owner = admission.PackingAdmission.__new__(admission.PackingAdmission)
        self.owner.folder = self.folder
        self.owner.compiler = types.SimpleNamespace(runtime_tuple=self.runtime, expected_hepta=self.hepta,
                                                    _core=types.SimpleNamespace(sources=self.sources))
        self.owner.pair = types.SimpleNamespace(read=current.read, read_record=current.read_pinned_record,
            descriptor=self.descriptor, admit_inner=readmit, recheck=lambda: self.calls.append('recheck'))

    def save_record(self):
        (self.path.parent / 'CURRENT_PUBLIC_MEMBER.json').write_bytes(current.encode(self.record))

    def check(self):
        return self.owner._member(self.path, self.record, self.source, self.dependency)

    def test_actual_temporary_bytes_require_original_producer_readmission(self):
        result = self.check()
        self.assertEqual(result['source'], current.pin(self.source))
        self.assertEqual(result['image'], current.pin(self.image))
        self.assertEqual(self.calls, ['original-producer-readmission'])
        self.assertTrue(result['producer']['synthetic_control_only'])

    def test_public_source_image_and_original_manifest_are_byte_bound(self):
        for path in (self.path.parent / 'source.hepta', self.path.parent / 'module.image.bin', self.original_path):
            original = path.read_bytes()
            path.write_bytes(original + b'changed')
            try:
                with self.subTest(path=path.name), self.assertRaises(ValueError):
                    self.check()
            finally:
                path.write_bytes(original)
        self.assertEqual(self.calls, [])

    def test_missing_original_build_is_not_replaced_by_a_public_copy(self):
        path = Path(self.record['original_build_receipt_path'])
        data = path.read_bytes()
        path.unlink()
        (self.path.parent / 'build.json').write_bytes(data)
        with self.assertRaises(FileNotFoundError):
            self.check()

    def test_registration_and_complete_producer_summary_are_independent_checks(self):
        self.record['producer_admission'] = {}
        with self.assertRaisesRegex(ValueError, 'registration'):
            self.check()
        self.save_record()
        with self.assertRaisesRegex(ValueError, 'producer summary'):
            self.check()
        self.assertEqual(self.calls, [])

    def test_recheck_keeps_original_reader_and_nine_member_snapshot(self):
        self.owner.capability_members = {'synthetic-capability': self.record}
        self.owner._capability_snapshot = copy.deepcopy(self.owner.capability_members)
        self.owner._record = {'new_native_calls': 0, 'synthetic_control_only': True}
        returned = self.owner.recheck()
        returned['new_native_calls'] = 1
        self.assertEqual(self.owner.recheck()['new_native_calls'], 0)
        self.owner.capability_members['synthetic-capability']['buffer_profile'] = 'history.v1'
        with self.assertRaisesRegex(ValueError, 'inventory changed'):
            self.owner.recheck()
        self.assertEqual(self.calls, ['recheck', 'recheck', 'recheck'])

    def test_all_nine_capabilities_and_tenth_packer_are_mandatory(self):
        profile = {'members': [{'id': i} for i in range(9)]}
        root = Path('/synthetic-prior')
        paths = [root / 'compiler/public-members' / ('current-authority-pack-member-' + str(i))
                 / 'current-public.manifest.json' for i in range(9)]
        packer = root / 'compiler/public-members' / admission.PACKER_NAME / 'current-public.manifest.json'
        records = {str(path): {} for path in (*paths, packer)}
        self.assertEqual(admission.member_paths(root, profile, records), (paths, packer))
        for missing in (str(paths[0]), str(packer)):
            changed = {name: row for name, row in records.items() if name != missing}
            with self.assertRaisesRegex(ValueError, 'tenth packer'):
                admission.member_paths(root, profile, changed)
            changed[str(root / 'unrelated-manifest.json')] = {}
            with self.assertRaisesRegex(ValueError, 'record domain'):
                admission.member_paths(root, profile, changed)
        changed = copy.deepcopy(profile)
        changed['members'][8]['id'] = 7
        with self.assertRaisesRegex(ValueError, 'record domain'):
            admission.member_paths(root, changed, records)


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    strict = (result.wasSuccessful() and result.testsRun == 26
        and not any((result.skipped, result.failures, result.errors, result.expectedFailures, result.unexpectedSuccesses)))
    print(json.dumps({'schema': 'hia.current-authority-os-source-controls.v1', 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses),
        'passed': strict, 'synthetic_record_controls': True, 'new_native_executions': 0}), flush=True)
    raise SystemExit(0 if strict else 1)
