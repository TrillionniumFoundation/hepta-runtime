import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('final_scope', HERE/'mac_native_final_scope_r2.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FinalScopeControls(unittest.TestCase):
    def setUp(self):
        self.good = {'status': 'PASS', 'evidence_errors': [], 'native_finite_public_subset_checks_passed': True,
                     'direct_child_namespace_echild': True, 'runtime_source_unchanged': True,
                     'core_source_unchanged': True, 'native_finite_public_subset_qualified': False}

    def test_positive_only_after_all_original_cleanup(self):
        m.finalize_native_scope(self.good)
        self.assertIs(self.good['native_finite_public_subset_qualified'], True)

    def test_failed_or_missing_status_revokes_early_positive(self):
        for status in ('FAIL', 'STARTED', None):
            value = {**self.good, 'status': status, 'native_finite_public_subset_qualified': True}
            m.finalize_native_scope(value)
            self.assertIs(value['native_finite_public_subset_qualified'], False)
            self.assertIs(value['native_finite_public_subset_checks_passed'], True)

    def test_native_check_failure_or_missing_is_not_qualified(self):
        for flag in (False, None, 1, 'true'):
            value = {**self.good, 'native_finite_public_subset_checks_passed': flag}
            m.finalize_native_scope(value)
            self.assertFalse(value['native_finite_public_subset_qualified'])

    def test_echild_is_required(self):
        for flag in (False, None, 1):
            value = {**self.good, 'direct_child_namespace_echild': flag}
            m.finalize_native_scope(value)
            self.assertFalse(value['native_finite_public_subset_qualified'])

    def test_both_physical_sources_are_required(self):
        for field in ('runtime_source_unchanged', 'core_source_unchanged'):
            for flag in (False, None, 1):
                value = {**self.good, field: flag}
                m.finalize_native_scope(value)
                self.assertFalse(value['native_finite_public_subset_qualified'])

    def test_subject_or_source_finally_error_revokes_scope(self):
        for errors in (['binary changed'], ['source changed'], None):
            value = {**self.good, 'evidence_errors': errors, 'native_finite_public_subset_qualified': True}
            m.finalize_native_scope(value)
            self.assertFalse(value['native_finite_public_subset_qualified'])

    def test_rechecking_after_later_failure_revokes_prior_true(self):
        value = copy.deepcopy(self.good)
        m.finalize_native_scope(value)
        self.assertTrue(value['native_finite_public_subset_qualified'])
        value['status'] = 'FAIL'
        m.finalize_native_scope(value)
        self.assertFalse(value['native_finite_public_subset_qualified'])

    def test_actual_r1_success_fences_satisfy_new_predicate(self):
        p = Path('/Users/qianqi/hia-runtime7e6e-b0a7-arm-consumer-a79e-r1/mac-public-native-owner-r1/REPORT.json')
        raw = p.read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()),
                         (6907, '1516bdb465a1921ee7f97901e319ef59a36a75c089c72c8034413ca23fe80480'))
        value = json.loads(raw)
        value['native_finite_public_subset_checks_passed'] = value['native_finite_public_subset_qualified']
        m.finalize_native_scope(value)
        self.assertTrue(value['native_finite_public_subset_qualified'])
        self.assertFalse(value['whole_release_qualified'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
