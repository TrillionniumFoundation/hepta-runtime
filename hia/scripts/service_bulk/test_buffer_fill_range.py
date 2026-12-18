"""Finite semantic and exact inverse controls for explicit fill lowering."""
from __future__ import annotations
from copy import deepcopy
import hashlib
import unittest

import project_buffer_fill_range as projection
from hepta.hia_program import verify_program, HIAProgramRejected
from hepta.hia_agent_buffers import reference_observation


def program(*, prefix=False, twice=False, effects=None):
    p = projection
    args = p.typed_parameters('v', p.ARGUMENT_TYPES)
    operations = []
    if prefix:
        operations += [p.constant('prefix_at', 'usize', 0), p.constant('prefix', 'u8', 137),
                       p.instruction('buffer.store', ['v0', 'prefix_at', 'prefix'])]
    operations.append(p.instruction('buffer.fill_range', ['v0', 'v1', 'v2', 'v3']))
    if twice:
        operations.append(p.instruction('buffer.fill_range', ['v0', 'v1', 'v2', 'v3']))
    operations.append(p.instruction('int.cast', ['v3'], [('wide_answer', 'u64')], mode='wrap'))
    operations.append(p.instruction('int.cast', ['wide_answer'], [('answer', 'u32')], mode='wrap'))
    return {'schema': 'hepta.hia.program.v8', 'module': 'fill_range_projection_controls',
        'functions': [{'name': 'f0', 'params': args, 'returns': ['u32'],
            'effects': list(p.EFFECTS if effects is None else effects), 'entry': 'b0',
            'blocks': [p.block('b0', args, operations, {'op': 'ret', 'values': ['answer']})]}]}


def observation(checked, initial, offset, count, value):
    return reference_observation(checked,
        {'function': 'f0', 'arguments': [{'bytes_hex': initial.hex()}, offset, count, value]},
        (('f0', 65536),), steps=100000, heap=0)


class FillRangeProjectionTests(unittest.TestCase):
    def test_complete_verified_inverse_and_effects(self):
        original = verify_program(program())
        before = original.as_dict()
        result, proof = projection.project(original)
        self.assertEqual(projection.restore(result, proof).as_dict(), before)
        self.assertEqual(projection.verify_projection(original, result, proof).as_dict(), before)
        self.assertEqual(original.as_dict(), before)
        self.assertEqual(result.as_dict()['functions'][0]['effects'], before['functions'][0]['effects'])
        self.assertEqual(proof['projected_shape']['functions'], 2)
        self.assertEqual(proof['projected_shape']['blocks'], 7)
        self.assertFalse(proof['native_semantic_projection_qualified'])
        self.assertFalse(proof['semantic_contract']['execution_fuel_cost_preserved'])

    def test_nofill_projection_is_exact_and_adds_no_helper(self):
        document = program()
        document['functions'][0]['blocks'][0]['ops'].pop(0)
        checked = verify_program(document)
        result, proof = projection.project(checked)
        self.assertEqual(result.as_dict(), checked.as_dict())
        self.assertEqual(proof['operation_mapping'], [])
        self.assertEqual(proof['helper_functions'], {})

    def test_two_operations_reuse_one_typed_helper(self):
        checked = verify_program(program(twice=True))
        result, proof = projection.project(checked)
        self.assertEqual(len(proof['helper_functions']), 1)
        self.assertEqual(len(proof['operation_mapping']), 2)
        self.assertEqual(projection.restore(result, proof).as_dict(), checked.as_dict())

    def test_no_silent_original_effect_widening(self):
        checked = verify_program(program(effects=['write', 'trap']))
        with self.assertRaisesRegex(ValueError, 'existing read/write/trap'):
            projection.project(checked)

    def test_explicit_word_projection_order(self):
        document = program()
        document['schema'] = 'hepta.hia.program.v9'
        with self.assertRaisesRegex(ValueError, 'explicit Core v8'):
            projection.project(verify_program(document))

    def test_readonly_destination_and_unknown_attributes_rejected(self):
        document = program()
        document['functions'][0]['params'][0]['type'] = 'readbuf'
        document['functions'][0]['blocks'][0]['params'][0]['type'] = 'readbuf'
        with self.assertRaises(HIAProgramRejected):
            projection.project(document)
        document = program()
        document['functions'][0]['blocks'][0]['ops'][0]['attrs']['assume_in_bounds'] = True
        with self.assertRaises(HIAProgramRejected):
            projection.project(document)

    def test_unused_result_and_helper_names_are_fresh(self):
        document = program()
        original = document['functions'][0]
        original['blocks'][0]['ops'].insert(0, projection.constant('fill_range_unused_0', 'u64', 19))
        other = deepcopy(original)
        other['name'] = 'f12'
        document['functions'].append(other)
        checked = verify_program(document)
        result, proof = projection.project(checked)
        self.assertEqual(set(proof['helper_functions']), {'f13'})
        self.assertTrue(all(row['projected']['out'][0]['name'] == 'fill_range_unused_1'
                            for row in proof['operation_mapping']))
        self.assertEqual(projection.restore(result, proof).as_dict(), checked.as_dict())

    def test_recursive_scc_is_not_split_or_removed(self):
        document = program()
        function = document['functions'][0]
        function['blocks'][0]['ops'].insert(1, projection.instruction('call',
            ['v0', 'v1', 'v2', 'v3'], [('ignored', 'u32')], function='f0'))
        checked = verify_program(document)
        result, proof = projection.project(checked)
        self.assertEqual(proof['recursive_sccs'], [['f0']])
        self.assertEqual(projection.restore(result, proof).as_dict(), checked.as_dict())

    def test_missing_or_duplicate_map_rejected(self):
        result, proof = projection.project(verify_program(program()))
        for rows in ([], proof['operation_mapping'] * 2):
            modified = deepcopy(proof)
            modified['operation_mapping'] = rows
            with self.assertRaises(ValueError):
                projection.restore(result, modified)

    def test_original_instruction_map_tamper_rejected(self):
        result, proof = projection.project(verify_program(program()))
        modified = deepcopy(proof)
        modified['operation_mapping'][0]['original']['args'][1] = 'v2'
        with self.assertRaises(ValueError):
            projection.restore(result, modified)

    def test_helper_byte_tamper_with_updated_outer_hash_rejected(self):
        result, proof = projection.project(verify_program(program()))
        document, modified = result.as_dict(), deepcopy(proof)
        document['functions'][-1]['blocks'][4]['ops'][0]['attrs']['value'] = 1
        verified = verify_program(document)
        modified['projected_canonical_document'] = projection.pin(projection.canonical(verified.as_dict()))
        with self.assertRaisesRegex(ValueError, 'typed fill helper'):
            projection.restore(verified, modified)

    def test_unchanged_function_tamper_rejected(self):
        result, proof = projection.project(verify_program(program()))
        document = result.as_dict()
        document['module'] = 'foreign_source'
        with self.assertRaisesRegex(ValueError, 'projected document'):
            projection.restore(verify_program(document), proof)

    def test_vm_complete_extent_boundary_matrix(self):
        original = verify_program(program())
        projected, _ = projection.project(original)
        total, traps = 0, 0
        for length in (0, 1, 2, 7, 8, 15, 16, 31, 64):
            initial = bytes((i * 29 + 197) % 256 for i in range(length))
            offsets = sorted({0, 1, max(0, length - 1), length, length + 1,
                              1 << 32, 1 << 63, (1 << 64) - 1})
            counts = sorted({0, 1, 2, length, length + 1, 1 << 32, (1 << 64) - 1})
            for offset in offsets:
                for count in counts:
                    for value in (0, 255):
                        with self.subTest(length=length, offset=offset, count=count, value=value):
                            a = observation(original, initial, offset, count, value)
                            b = observation(projected, initial, offset, count, value)
                            for field in ('status', 'trap_code', 'values', 'buffers'):
                                self.assertEqual(a.get(field), b.get(field))
                            valid = offset <= length and count <= length - offset
                            expected = bytearray(initial)
                            if valid:
                                expected[offset:offset + count] = bytes([value]) * count
                                self.assertEqual(b['values'], [value])
                            else:
                                traps += 1
                                self.assertEqual(b['trap_code'], 'bounds')
                            self.assertEqual(b['buffers'][0]['sha256'], hashlib.sha256(expected).hexdigest())
                            self.assertEqual(b['ledger']['resources']['live_local_loans'], 0)
                            total += 1
        self.assertEqual(total, 866)
        self.assertGreater(traps, 600)

    def test_prior_writes_preserved_and_fill_never_partially_writes_on_refusal(self):
        original = verify_program(program(prefix=True))
        projected, _ = projection.project(original)
        initial = bytes(range(16))
        expected = bytes([137]) + initial[1:]
        for offset, count in ((16, 1), (17, 0), (15, 2), (2, (1 << 64) - 1)):
            a = observation(original, initial, offset, count, 255)
            b = observation(projected, initial, offset, count, 255)
            self.assertEqual(a['trap_code'], 'bounds')
            self.assertEqual(b['trap_code'], 'bounds')
            self.assertEqual(a['buffers'], b['buffers'])
            self.assertEqual(b['buffers'][0]['sha256'], hashlib.sha256(expected).hexdigest())


if __name__ == '__main__':
    unittest.main()
