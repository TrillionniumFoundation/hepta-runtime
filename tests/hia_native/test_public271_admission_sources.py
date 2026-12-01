"""Refuse altered public271 source/ownership domains without running native gates."""
from pathlib import Path
import ast
import copy
import gzip
import hashlib
import importlib.util
import json
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
BASE = 'authoring/rea_verify_admission'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


READER = load('public271_source_control_reader', ROOT / 'scripts/hia_public271_admission.py')
AUTHOR = load('public271_source_control_author', ROOT / BASE / 'author.py')
CHECKOUT = load('public271_source_control_checkout', ROOT / BASE / 'checkout.py')
BINDER = load('public271_source_control_binder', ROOT / BASE / 'bind_sources.py')
BUSINESS = load('public271_source_control_business', ROOT / 'scripts/qualify_hia_public271_business.py')
HEALTH = load('public271_source_control_health', ROOT / 'scripts/qualify_hia_public271_health.py')
REA = load('public271_source_control_rea', ROOT / 'scripts/qualify_hia_public271_rea.py')


class Public271SourceAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile_raw = (ROOT / READER.PROFILE).read_bytes()
        cls.profile = json.loads(cls.profile_raw)
        cls.recipe = json.loads((ROOT / BASE / 'RECIPE.json').read_bytes())

    def test_01_fixed_complete_predecessor_reader_and_graph(self):
        for name, count, digest in (
            ('scripts/hia_combined259_admission.py', 34931,
             'd51e6616a74a030a61f880dc58ac6bf0f05e62d3867e7c4b42d7475e7cece45e'),
            ('authoring/runtime_combined259_qualification_v1/GRAPH.json', 69973,
             '9510d1a7f0cea5fd765352f0005bef1f31668e8e3390b0857edfe0139ca37ae7'),
        ):
            raw = (ROOT / name).read_bytes()
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (count, digest))

    def test_02_original_object_and_native_pack_helpers_unchanged(self):
        old = ast.parse((ROOT / 'scripts/hia_combined259_admission.py').read_bytes())
        new = ast.parse((ROOT / 'scripts/hia_public271_admission.py').read_bytes())
        old = {n.name: ast.dump(n, include_attributes=False) for n in old.body if isinstance(n, ast.FunctionDef)}
        new = {n.name: ast.dump(n, include_attributes=False) for n in new.body if isinstance(n, ast.FunctionDef)}
        expected = set(old) - {'admit_build', 'admit_source_generation'}
        self.assertGreaterEqual(len(expected), 10)
        self.assertEqual({n: old[n] for n in expected}, {n: new[n] for n in expected})

    def test_03_complete_observer_ast_and_support_inverses(self):
        outputs, report = AUTHOR.produce(ROOT, compare=True)
        self.assertEqual(len(outputs), 22)
        self.assertEqual(len(report['outputs']), 17)
        self.assertEqual(len(report['support_outputs']), 5)
        self.assertEqual(report['total_derived_observers'], 18)
        self.assertTrue(all(r['entire_original_byte_inverse'] and r['business_ast_equal'] for r in report['outputs']))
        self.assertTrue(all(r['complete_original_byte_inverse'] for r in report['support_outputs']))
        self.assertFalse(report['native_executed'])
        self.assertFalse(report['historical_pass_transferred'])

    def test_04_all_original_process_arguments_and_deadlines_unchanged(self):
        def calls(raw):
            return sorted(ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(raw))
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and (n.func.attr in ('run', 'Popen', 'wait', 'receive', 'settimeout')
                     or any(k.arg == 'timeout' for k in n.keywords)))
        for row in self.recipe['files']:
            with self.subTest(target=row['target']):
                self.assertEqual(calls((ROOT / row['retained']).read_bytes()), calls((ROOT / row['target']).read_bytes()))

    def test_05_current_graph_profile_is_pinned_and_complete(self):
        self.assertEqual((len(self.profile_raw), hashlib.sha256(self.profile_raw).hexdigest()),
                         (READER.PROFILE_BYTES, READER.PROFILE_SHA256))
        counts = self.profile['counts']
        self.assertEqual([counts[n] for n in ('direct_members', 'physical_images', 'private_slots', 'runtime_hia_images')],
                         [157, 172, 109, 271])
        self.assertEqual(len(self.profile['rea']['core_sources']), 14)
        self.assertEqual(len(self.profile['rea']['table_roles']), 13)
        self.assertEqual(self.profile['tables']['extra'][105:],
                         ['rea_verify_params', 'rea_verify_gateway', 'rea_verify_roots', None])

    def test_06_actual_prior_and_current_mechanical_source_inverse(self):
        receipt = READER.admit_rea_source(ROOT, self.profile)
        self.assertTrue(receipt['complete_prior_source_inverse'])
        self.assertTrue(receipt['complete_current_source_replay'])
        self.assertFalse(receipt['old_graph_authority_changed'])
        self.assertFalse(receipt['native_execution_inferred'])
        self.assertEqual(receipt['old_descriptor_slots_unchanged'], 105)
        receipt = READER.admit_source_generation(ROOT, self.profile)
        self.assertTrue(receipt['complete_original_source_inverse'])
        self.assertFalse(receipt['native_execution_inferred'])

    def test_07_old_slot_mutation_refused(self):
        profile = copy.deepcopy(self.profile)
        profile['tables']['extra'][94] = 'rea_verify_params'
        with self.assertRaisesRegex(ValueError, 'retained descriptor domains'):
            READER.admit_rea_source(ROOT, profile)

    def test_08_retained_direct_image_source_mutation_refused(self):
        profile = copy.deepcopy(self.profile)
        row = next(r for r in profile['members'] if r['name'] == 'value')
        row['identity']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'retained direct HIA source identity'):
            READER.admit_rea_source(ROOT, profile)

    def test_09_duplicate_new_member_refused(self):
        profile = copy.deepcopy(self.profile)
        profile['members'][-6] = copy.deepcopy(profile['members'][-7])
        with self.assertRaisesRegex(ValueError, 'new direct-member domain'):
            READER.admit_rea_source(ROOT, profile)

    def test_10_actual_fixed_layout_is_nonoverlapping(self):
        result = READER.admit_rea_layout(ROOT, self.profile)
        self.assertEqual((result['engine_bytes'], result['node_bytes'], result['descriptor_end']), (16384, 4096, 15168))
        self.assertFalse(result['body_slot108_has_work_allocation_bit'])
        self.assertTrue(result['original_node_extent_unchanged'])

    def changed_layout(self, name, before, after):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in ('scripts/runtime_mcp_extra_engine.S', 'scripts/runtime_mcp_task_rea_verify.S',
                         'scripts/runtime_rea_verify_worker.S', 'scripts/rea_public_verify_engine.S',
                         'scripts/runtime_mcp_task_storage.S'):
                raw = (ROOT / path).read_text()
                if path == name:
                    self.assertEqual(raw.count(before), 1)
                    raw = raw.replace(before, after, 1)
                target = root / path
                target.parent.mkdir(exist_ok=True)
                target.write_text(raw)
            with self.assertRaises(ValueError):
                READER.admit_rea_layout(root, self.profile)

    def test_11_original_bitmap_overlap_refused(self):
        self.changed_layout('scripts/runtime_mcp_extra_engine.S', '.equ RG_WORK_HIGH, 16128', '.equ RG_WORK_HIGH, 14912')

    def test_12_body_owner_work_allocation_bit_refused(self):
        self.changed_layout('scripts/runtime_mcp_task_rea_verify.S', '.equ PRV_WORK,0x40000000000', '.equ PRV_WORK,0x140000000000')

    def test_13_request_node_overrun_refused(self):
        self.changed_layout('scripts/runtime_mcp_task_rea_verify.S', '.equ PN_RV_STORAGE,3896', '.equ PN_RV_STORAGE,4096')

    def test_14_complete_health_capture_reader_and_cases_preserved(self):
        prior = load('public271_retained_health_control', ROOT / 'scripts/qualify_hia_combined259_health_v1.py')
        raw = (ROOT / HEALTH.CAPTURES).read_bytes()
        self.assertEqual(HEALTH.captures(raw), prior.captures(raw))
        for transport in ('controlled', 'openssh'):
            self.assertEqual(HEALTH.expected_cases(transport), prior.expected_cases(transport))
        for name in ('captures', 'expected_cases'):
            def function(path):
                return next(n for n in ast.parse(path.read_bytes()).body if isinstance(n, ast.FunctionDef) and n.name == name)
            self.assertEqual(ast.dump(function(ROOT / 'scripts/qualify_hia_combined259_health_v1.py'), include_attributes=False),
                             ast.dump(function(ROOT / 'scripts/qualify_hia_public271_health.py'), include_attributes=False))

    def producer(self):
        return dict(schema='hepta.runtime.public271.fresh-native-build-observation.v1', status='PUBLIC271_NATIVE_BUILD_PASS',
                    subject_commit='1' * 40, observer_commit='2' * 40, event_commit='3' * 40, invocation='11-1',
                    direct_members=157, physical_images=172, runtime_hia_images=271,
                    public_mcp_qualified=False, historical_native_pass_transferred=False)

    def test_15_same_invocation_fresh_build_identity_required(self):
        result = self.producer()
        BUSINESS.require_build_identity(result, '1' * 40, '2' * 40, '3' * 40, '11-2')
        for field, value in (('subject_commit', '4' * 40), ('invocation', '12-1'), ('invocation', '11-3'),
                             ('runtime_hia_images', 259), ('historical_native_pass_transferred', True)):
            changed = {**result, field: value}
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                BUSINESS.require_build_identity(changed, '1' * 40, '2' * 40, '3' * 40, '11-2')

    def current_names(self):
        # During development the final source binder is owned separately. The
        # production checkout verifier additionally requires exact binding equality.
        names = set(json.loads((ROOT / CHECKOUT.CATALOG).read_bytes())['paths'])
        names.update(str(p.relative_to(ROOT)) for p in (ROOT / BASE).rglob('*') if p.is_file())
        names.add(CHECKOUT.SOURCE_CONTROL)
        names.add(CHECKOUT.WORKFLOW)
        names.discard(CHECKOUT.BINDING)
        return sorted(names)

    def test_16_whole_original_workflow_inverse_and_budgets(self):
        generated, report = CHECKOUT.derive(ROOT, self.current_names())
        self.assertTrue(report['complete_original_workflow_inverse'])
        self.assertEqual(report['original_scheduling_minutes'], [15, 15, 15])
        self.assertEqual(report['original_jobs_preserved'], 3)
        self.assertEqual(report['retained_business_lanes'], 3)
        self.assertEqual(report['retained_health_transports'], 2)
        self.assertFalse(report['native_executed'])
        self.assertIn(b'qualify_hia_public271_build.py', generated)
        self.assertNotIn(b'runtime/scripts/qualify_hia_combined259_build.py', generated)

    def test_17_checkout_path_injection_refused(self):
        for added in ('../escape', 'injected\n          timeout-minutes: 60', '/absolute'):
            with self.subTest(path=added), self.assertRaises(ValueError):
                CHECKOUT.derive(ROOT, sorted([*self.current_names(), added]))

    def test_18_full_derived_driver_preimages_and_syntax(self):
        for row in self.recipe['support_files']:
            with self.subTest(target=row['target']):
                self.assertEqual(AUTHOR.pin((ROOT / row['retained']).read_bytes()), row['original_identity'])
                self.assertEqual(AUTHOR.pin((ROOT / row['target']).read_bytes()), row['generated_identity'])
                ast.parse((ROOT / row['target']).read_bytes())

    def test_19_restore_fixture_only_changes_two_abi_constants(self):
        before = (ROOT / 'tests/hia_native/test_read_fallback_restore.py').read_bytes()
        after = (ROOT / 'tests/hia_native/public271_read_fallback_restore.py').read_bytes()
        self.assertEqual(before.replace(b'14912', b'16128').replace(b'14920', b'16136'), after)
        def normalized(raw):
            tree = ast.parse(raw)
            for node in tree.body:
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'HARNESS' for t in node.targets):
                    node.value = ast.Constant(value='FIXED_ABI_LAYOUT')
            return ast.dump(tree, include_attributes=False)
        self.assertEqual(normalized(before), normalized(after))
        domain = self.profile['observer_source_domain']
        self.assertEqual(domain['total_derived_observers'], 18)
        self.assertEqual(len(domain['paths']), 18)
        self.assertIn('tests/hia_native/public271_read_fallback_restore.py', self.profile['source_inputs'])

    def test_20_worker_bitmap_overlap_refused(self):
        self.changed_layout('scripts/runtime_rea_verify_worker.S', '.equ RRV_WORKER_COUNT,15192',
                            '.equ RRV_WORKER_COUNT,16128')

    def test_21_poll_pending_overlap_refused(self):
        self.changed_layout('scripts/runtime_mcp_task_storage.S', '.equ PM_PENDING,816', '.equ PM_PENDING,808')

    def test_22_native_owner_extent_change_refused(self):
        self.changed_layout('scripts/rea_public_verify_engine.S', '.equ CTX_SIZE,303104', '.equ CTX_SIZE,303112')

    def altered_original_replay(self, change, expected_error):
        """Reader refusal controls; actual Rust execution is qualified separately."""
        requests = (ROOT / 'qualification/rea_public_verify_original_v1/original-requests.jsonl.gz').read_bytes()
        results = (ROOT / 'qualification/rea_public_verify_original_v1/original-results.jsonl.gz').read_bytes()
        rows = [json.loads(line) for line in gzip.decompress(results).split(b'\n') if line]
        change(rows)
        raw = b''.join(json.dumps(row, ensure_ascii=False, separators=(',', ':')).encode() + b'\n' for row in rows)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / 'reader-control-executable'
            executable.write_bytes(b'not an executed original oracle')
            completed = REA.subprocess.CompletedProcess([], 0, stdout=raw, stderr=b'')
            with mock.patch.object(REA.subprocess, 'run', return_value=completed) as process:
                with self.assertRaisesRegex(ValueError, expected_error):
                    REA.replay_original_oracle(executable, REA.pin(executable.read_bytes()), requests, results, root / 'replay')
                self.assertEqual(process.call_count, 1)
                self.assertEqual(process.call_args.kwargs['timeout'], 120)

    def test_23_changed_fresh_original_canonical_input_refused(self):
        def change(rows):
            rows[0]['canonical_input'] = str(rows[0].get('canonical_input')) + 'changed'
        self.altered_original_replay(change, 'complete fresh original result or canonical_input differs')

    def test_24_incomplete_fresh_original_reference_domain_refused(self):
        self.altered_original_replay(lambda rows: rows.pop(), 'omitted complete result records')


    def test_25_workflow_uses_the_current_generation_binding_author(self):
        generated, report = CHECKOUT.derive(ROOT, self.current_names())
        current = 'runtime/authoring/rea_verify_admission/bind_sources.py'
        original = 'runtime/authoring/public_filebytes_combined_v1/bind_sources.py'
        self.assertIn(('python3 -I -B ' + current + ' \\\n').encode(), generated)
        self.assertNotIn(('python3 -I -B ' + original + ' \\\n').encode(), generated)
        self.assertIn(BINDER.SELF, report['selected_paths'])
        self.assertIn(BINDER.ORIGINAL_BINDER, report['selected_paths'])
        self.assertEqual(BINDER.pin((ROOT / BINDER.ORIGINAL_BINDER).read_bytes()),
                         BINDER.ORIGINAL_BINDER_PIN)

    def test_26_independent_binding_reproduces_the_complete_current_domain(self):
        value = BINDER.generate(ROOT)
        self.assertEqual(BINDER.encoded(value), (ROOT / CHECKOUT.BINDING).read_bytes())
        self.assertEqual(set(value['sources']), set(self.current_names()))
        self.assertEqual(len(value['sources']), 1865)
        self.assertEqual(set(value['configured_filebytes_composition']['source_modes']),
                         set(value['sources']))
        self.assertEqual([value['current_layout'][key] for key in (
            'direct_hia_members', 'descriptor_slots', 'expected_physical_containers',
            'expected_runtime_hia_images')], [157, 109, 172, 271])
        self.assertEqual(value['qualification']['combined_native_build'], 'NOT_RUN')
        self.assertEqual(value['qualification']['combined_public_routes'], 'NOT_RUN')
        self.assertFalse(value['public_rea_verify_extension']['current_fresh_build_qualified'])
        self.assertFalse(value['public_rea_verify_extension']['current_public_routes_qualified'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
