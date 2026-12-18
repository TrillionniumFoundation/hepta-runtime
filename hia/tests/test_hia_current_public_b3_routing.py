# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Conservative original-B3 routing controls; no native source is executed."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_hia_service_g3 as g3
from test_public_hia_service_g3 import core, LIMITS, operation


def contract():
    return {'limits': deepcopy(LIMITS),
        'abi': {'source_entry': 'first defined function; emitted public symbol stays f0',
                'core_types': ['readbuf', 'mutbuf', 'mutbuf'], 'core_return': 'u32'},
        'support': [{'area': 'recursion', 'status': 'bounded_subset', 'items': [
            'direct self call immediately returning its exact zero-to-three scalar/owner/loan result tuple in order',
            'parallel argument staging and same-frame entry jump',
            'non-tail self calls and mutual recursion rejected',
            'non-tail cycles in non-entry-reachable functions rejected'],
            'limits': {'additional_frames_per_self_tail_call': 0}}]}


def tail_program():
    value = core()
    block = value['functions'][0]['blocks'][0]
    block['ops'] = [{'op': 'call', 'args': ['s', 'o', 'w'],
                     'out': [{'name': 'answer', 'type': 'u32'}], 'attrs': {'function': 'f0'}}]
    block['term'] = {'op': 'ret', 'values': ['answer']}
    return value


class CurrentPublicB3RoutingControls(unittest.TestCase):
    def plan(self, value):
        return g3.source_plan(value, LIMITS, public_b3_contract=contract())

    def test_first_defined_symbol_keeps_original_source_and_public_abi(self):
        value = core(); value['functions'][0]['name'] = 'f16'; before = deepcopy(value)
        with self.assertRaisesRegex(ValueError, 'entry ABI'): g3.source_plan(value, LIMITS)
        result = self.plan(value)
        self.assertEqual(result['producer_path'], 'cold-b3')
        self.assertEqual(result['public_b3_source_contract']['entry_source_name'], 'f16')
        self.assertEqual(result['public_b3_source_contract']['emitted_public_symbol'], 'f0')
        self.assertEqual(value, before)

    def test_public_entry_still_requires_original_three_buffers_and_u32(self):
        for field in ('params', 'returns'):
            value = core()
            if field == 'params': value['functions'][0]['params'][0]['type'] = 'mutbuf'
            else: value['functions'][0]['returns'] = ['u64']
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'entry ABI'):
                self.plan(value)

    def test_exact_self_tail_is_preselected_without_changing_service_route(self):
        value = tail_program(); before = deepcopy(value)
        self.assertEqual(g3.source_plan(value, LIMITS)['producer_path'], 'recursive-bool-g3')
        result = self.plan(value)
        self.assertEqual(result['producer_path'], 'cold-b3')
        self.assertEqual(result['public_b3_source_contract']['exact_self_tail_blocks'], {'f0': ['b0']})
        self.assertEqual(result['recursive_functions'], [])
        self.assertFalse(result['failure_fallback_allowed'])
        self.assertEqual(value, before)

    def test_non_tail_or_changed_return_is_never_classified_as_b3_tail(self):
        for edit in ('following_op', 'different_return', 'different_type', 'missing_argument'):
            value = tail_program(); block = value['functions'][0]['blocks'][0]
            if edit == 'following_op': block['ops'].append(operation('buffer.store'))
            elif edit == 'different_return': block['term']['values'] = ['other']
            elif edit == 'different_type': block['ops'][0]['out'][0]['type'] = 'u64'
            else: block['ops'][0]['args'].pop()
            with self.subTest(edit=edit):
                result = self.plan(value)
                self.assertEqual(result['producer_path'], 'recursive-bool-g3')
                self.assertIn('explicit_recursive_SCC', result['reasons'])
                self.assertEqual(result['public_b3_source_contract']['exact_self_tail_blocks'], {})

    def test_one_valid_tail_does_not_hide_another_non_tail_call(self):
        value = tail_program(); block = value['functions'][0]['blocks'][0]
        block['ops'].insert(0, deepcopy(block['ops'][0]))
        result = self.plan(value)
        self.assertEqual(result['producer_path'], 'recursive-bool-g3')
        self.assertEqual(result['public_b3_source_contract']['exact_self_tail_blocks'], {})

    def test_nonentry_mutual_cycle_remains_a_complete_g3_requirement(self):
        value = core()
        for name, target in [('f1', 'f2'), ('f2', 'f1')]:
            function = deepcopy(tail_program()['functions'][0]); function['name'] = name
            function['blocks'][0]['ops'][0]['attrs']['function'] = target
            value['functions'].append(function)
        self.assertIn('explicit_recursive_SCC', self.plan(value)['reasons'])

    def test_non_f0_never_silently_enters_g3_or_changes_its_symbol(self):
        value = core(); value['functions'][0]['name'] = 'f16'
        value['functions'][0]['blocks'][0]['ops'] += [operation('buffer.store')] * 8192
        with self.assertRaisesRegex(ValueError, 'G3 entry must remain'): self.plan(value)

    def test_word64_and_unadmitted_loan_g3_domains_are_unchanged(self):
        value = tail_program(); value['schema'] = 'hepta.hia.program.v9'
        block = value['functions'][0]['blocks'][0]
        block['ops'].insert(0, operation('buffer.load.u64.le'))
        self.assertEqual(self.plan(value)['reasons'], ['explicit_word64_lowering'])
        block['ops'].insert(0, operation('borrow.read'))
        with self.assertRaisesRegex(ValueError, 'G3 bulk/loan'): self.plan(value)

    def test_wrong_or_missing_original_contract_cannot_authorize_b3_features(self):
        for field in ('entry', 'recursion', 'limits', 'extra_frame'):
            selected = contract()
            if field == 'entry': selected['abi']['source_entry'] = 'f0'
            elif field == 'recursion': selected['support'] = []
            elif field == 'limits': selected['limits']['functions'] += 1
            else: selected['support'][0]['limits']['additional_frames_per_self_tail_call'] = 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'source contract differs'):
                g3.source_plan(tail_program(), LIMITS, public_b3_contract=selected)


if __name__ == '__main__':
    unittest.main()
