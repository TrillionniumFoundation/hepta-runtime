"""Four artificial alias cases; no Hepta inputs, model, RNG, solver or DP."""
import json
import struct
import unittest
from alias_core import add_member, alias_key, check_requirements


class AliasTests(unittest.TestCase):
    def key(self, mask=(True, True, True, False, True, True), negative_zero=False):
        return alias_key(struct.pack('<49d', *([-0.0 if negative_zero else 0.0]*48+[1.0])), list(mask))

    def test_conflicting_required_actions(self):
        g, k = {}, self.key()
        add_member(g, k, [1, 2], {'id': 'x'})
        r = check_requirements(g, [{'key': k, 'action': 1}, {'key': k, 'action': 2}])
        self.assertFalse(r['alias_necessary_condition_pass'])
        self.assertEqual(r['violations'][0]['reason'], 'MUTUALLY_EXCLUSIVE_ACTIONS_AT_IDENTICAL_KEY')

    def test_masks_and_raw_signed_zero_are_not_collapsed(self):
        g, a = {}, self.key()
        b = self.key((True, True, False, False, True, True))
        c = self.key(negative_zero=True)
        for k in (a, b, c):
            add_member(g, k, [1], {'id': 'artificial'})
        self.assertEqual(len(g), 3)
        self.assertTrue(check_requirements(g, [{'key': a, 'action': 1},
            {'key': b, 'action': 1}])['alias_necessary_condition_pass'])

    def test_whole_group_safety_intersection(self):
        g, k = {}, self.key()
        add_member(g, k, [1, 2], {'id': 'old'})
        add_member(g, k, [1], {'id': 'new'})
        r = check_requirements(g, [{'key': k, 'action': 2}])
        self.assertFalse(r['alias_necessary_condition_pass'])
        self.assertEqual(r['violations'][0]['outside_safe_actions'], [2])

    def test_compatible_duplicate_path_requirements(self):
        g, k = {}, self.key()
        add_member(g, k, [1, 2], {'id': 'old'})
        add_member(g, k, [1, 4], {'id': 'new'})
        r = check_requirements(g, [{'key': k, 'action': 1, 'law': 'learned'},
            {'key': k, 'action': 1, 'law': 'independent'}])
        self.assertTrue(r['alias_necessary_condition_pass'])
        self.assertEqual(r['required_groups'][0]['safe_intersection'], [1])


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(AliasTests))
    print(json.dumps({'artificial_cases': result.testsRun, 'passed': result.wasSuccessful(),
        'real_world_scans': 0, 'model_calls': 0, 'value_DP': 0, 'occupancy_DP': 0, 'RNG': 0}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
