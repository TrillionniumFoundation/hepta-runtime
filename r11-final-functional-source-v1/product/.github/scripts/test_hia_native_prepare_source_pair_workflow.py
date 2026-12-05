"""Whole-workflow admission of the explicit source preparation overlap profile."""
from pathlib import Path
import hashlib
import importlib.util
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


w = load('source_pair_workflow_derivation', ROOT / '.github/scripts/hia_native_collector_workflow.py')
ci = load('source_pair_workflow_admission', ROOT / '.github/scripts/hia_current_native_ci.py')


class SourcePairWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.regular = (ROOT / ci.ORIGINAL_WORKFLOW).read_bytes()
        self.current = (ROOT / ci.CURRENT_WRAPPER).read_bytes()

    def test_complete_new_workflows_inverse_to_all_original_jobs_and_forward_exactly(self):
        prior = w.regular_source_pair_original(self.regular)
        self.assertEqual(hashlib.sha256(prior).hexdigest(), w.REGULAR_WORKFLOW_SELECTED_SHA256)
        self.assertNotEqual(prior, self.regular)
        rebuilt = prior
        for before, after, count in w.REGULAR_SOURCE_PAIR_CHANGES:
            self.assertEqual(rebuilt.count(before.encode()), count)
            rebuilt = rebuilt.replace(before.encode(), after.encode())
        self.assertEqual(rebuilt, self.regular)
        original, profile = w.regular_materializer_original(self.regular)
        self.assertEqual(profile['profile'], 'source-admission-overlap-v1')
        self.assertEqual(profile['materializer_profile'], 'single-working-v1')
        self.assertTrue(profile['original_control_command_order_preserved'])
        self.assertFalse(profile['whole_pipeline_qualified'])
        current_original = w.transform('runtime', self.current, inverse=True)
        jobs = current_original[current_original.index(b'jobs:\n'):].replace(ci.SELECTED_HEAD.encode(), ci.ORIGINAL_HEAD.encode())
        self.assertEqual(jobs, original[original.index(b'jobs:\n'):])
        self.assertEqual(w.transform('runtime', current_original), self.current)

    def test_each_partial_or_duplicate_source_pair_change_refuses(self):
        for raw, changes, admit in (
            (self.regular, w.REGULAR_SOURCE_PAIR_CHANGES, w.regular_materializer_original),
            (self.current, w.SOURCE_PAIR_CHANGES['runtime'], lambda value: w.transform('runtime', value, inverse=True)),
        ):
            for before, after, count in changes:
                self.assertEqual(raw.count(after.encode()), count)
                for changed in (raw.replace(after.encode(), before.encode(), 1),
                                raw.replace(after.encode(), after.encode() * 2, 1)):
                    with self.subTest(before=before[:60]), self.assertRaises(ValueError):
                        admit(changed)

    def test_actual_admission_preserves_every_original_budget_and_complete_input(self):
        result = ci.validate_original_wrapper(ROOT, ROOT)
        self.assertEqual(result['regular_workflow_selection']['profile'], 'source-admission-overlap-v1')
        self.assertEqual((result['prepare_seconds'], result['collect_seconds']), (900, 900))
        self.assertEqual((result['original_native_partitions'], result['original_rust_groups']), (11, 8))
        self.assertEqual(result['original_jobs_sha256'], ci.ORIGINAL_JOBS_PIN)
        self.assertEqual(result['complete_upstream_artifacts_still_required'], 12)
        self.assertFalse(result['whole_pipeline_qualified_by_source_admission'])

    def test_changed_profile_budget_compiler_or_any_later_original_command_refuses(self):
        edits = ((b'source-admission-overlap-v1', b'source-admission-overlap-v2'),
                 (b'timeout-minutes: 15', b'timeout-minutes: 16'),
                 (ci.ORIGINAL_COMPILER.encode(), b'0' * 40),
                 (b'hia_native_pipeline.py collect', b'hia_native_pipeline.py skipped'),
                 (b'--expected-source-head', b'--unchecked-source-head'))
        for raw, admit in ((self.regular, w.regular_materializer_original),
                           (self.current, lambda value: w.transform('runtime', value, inverse=True))):
            for before, after in edits:
                changed = raw.replace(before, after, 1)
                self.assertNotEqual(changed, raw)
                with self.subTest(before=before), self.assertRaises(ValueError):
                    admit(changed)

    def test_full_file_identity_and_source_derivation_drift_refuse(self):
        for raw, admit in ((self.regular, w.regular_materializer_original),
                           (self.current, lambda value: w.transform('runtime', value, inverse=True))):
            for changed in (raw[:-1], raw + b'# unreviewed\n'):
                with self.assertRaises(ValueError):
                    admit(changed)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in (ci.ORIGINAL_WORKFLOW, ci.ORIGINAL_SHARD, ci.CURRENT_SHARD,
                         ci.CURRENT_WRAPPER, ci.TRANSPORT_DERIVATION):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            ci.validate_original_wrapper(root, root)
            target = root / ci.TRANSPORT_DERIVATION
            target.write_bytes(target.read_bytes() + b'\n')
            with self.assertRaises(ValueError):
                ci.validate_original_wrapper(root, root)


if __name__ == '__main__':
    unittest.main()
