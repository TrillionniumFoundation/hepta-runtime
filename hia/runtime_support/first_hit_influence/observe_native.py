"""Bounded functional observations of an actually compiled HIA first-hit image."""
from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import random
import struct
import sys

from reference import (FastPathUnavailable, decode, encode, exact_binary64_inputs,
                       output_bytes, sequential_binary64, solve_optional)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def cases():
    rng = random.Random(0x174F17)
    for n in range(9):
        for style in ('dyadic', 'decimal', 'cancellation'):
            K = [[0.0] * n for _ in range(n)]
            for i in range(n):
                for j in range(i + 1, n):
                    K[i][j] = rng.randrange(0, 5) / (32 if style == 'dyadic' else 37)
            b = [rng.randrange(0, 4) / (32 if style == 'dyadic' else 41) for _ in range(n)]
            A = [rng.randrange(-32, 33) / (8 if style == 'dyadic' else 13) for _ in range(n)]
            if style == 'cancellation':
                A = [math.ldexp(x, 200 if i % 2 == 0 else 199) for i, x in enumerate(A)]
            yield f'{style}_s{n}', K, A, b
    yield 'candidate_occupancy', [[0.0, 0.75], [0.0, 0.0]], [0.125, -0.25], [0.5, 0.125]
    yield 'signed_zero', [[-0.0, -0.0], [0.0, 0.0]], [-0.0, -0.0], [-0.0, 0.0]
    yield 'subnormal_underflow', [[0.0, 0.5], [0.0, 0.0]], [0.0, -5e-324], [0.5, 0.5]
    yield 'subnormal_sum', [[0.0, 1.0], [0.0, 0.0]], [5e-324, 5e-324], [0.5, 0.5]
    yield 'large_cancellation', [[0.0, 0.5], [0.0, 0.0]], [sys.float_info.max / 4, -sys.float_info.max / 2], [0.25, 0.25]
    yield 'ties_even', [[0.0, 2.0 ** -53], [0.0, 0.0]], [1.0, 1.0], [0.5, 0.0]
    yield 'tiny_probability', [[0.0, 5e-324], [0.0, 0.0]], [0.0, sys.float_info.max], [0.5, 0.5]


def fraction_record(value):
    return {'numerator': str(value.numerator), 'denominator': str(value.denominator)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', required=True, type=Path)
    parser.add_argument('--image', required=True, type=Path)
    parser.add_argument('--image-sha256', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    image = args.image.resolve()
    if digest(image.read_bytes()) != args.image_sha256:
        raise ValueError('explicit compiled image pin differs')
    output = args.output.resolve()
    output.mkdir()
    sys.path.insert(0, str(args.hepta.resolve()))
    from tools.qualify_hia_selfhost import invoke

    rows = []
    def execute(label, payload, capacity=152, workspace=152):
        receipt, raw = invoke(output, label, image, payload, capacity=capacity,
                              workspace_size=workspace, workspace_fill=0x5a,
                              output_initial=b'\xa5' * capacity)
        if (receipt.get('status') != 'returned' or receipt.get('abi_status') != 0
                or receipt.get('source_unchanged') is not True
                or receipt.get('forbidden_compiler_modules_loaded') != []):
            raise AssertionError({'native_observation_failed': label, 'receipt': receipt})
        return receipt, raw

    for label, K, A, b in cases():
        payload = encode(K, A, b)
        receipt, raw = execute(label, payload)
        expected = sequential_binary64(K, A, b)
        if receipt['core_u32'] != 152 or raw != output_bytes(expected):
            raise AssertionError({'differential_failed': label, 'receipt': receipt,
                                  'native': raw.hex(), 'reference': output_bytes(expected).hex()})
        actual = decode(raw, len(A))
        exact_delta, exact_omega, exact_root = exact_binary64_inputs(K, A, b)
        left_error = Fraction(actual.root_backward) - exact_root
        right_error = Fraction(actual.root_forward) - exact_root
        scale = sum((abs(Fraction(b[i])) * abs(exact_delta[i]) for i in range(len(A))), Fraction(0))
        # Recorded descriptive bound for these finite functional cases only.
        # This is not an acceptance threshold or a general relative-error theorem.
        envelope = scale * Fraction(1, 2**44) + Fraction(1, 2**1060)
        row = {'name': label, 'support': len(A), 'input_sha256': digest(payload),
               'output_sha256': digest(raw), 'native_bitwise_reference_equal': True,
               'root_backward': actual.root_backward, 'root_forward': actual.root_forward,
               'root_duality_bitwise_equal': struct.pack('<d', actual.root_backward) == struct.pack('<d', actual.root_forward),
               'exact_root': fraction_record(exact_root),
               'backward_error': fraction_record(left_error), 'forward_error': fraction_record(right_error),
               'descriptive_envelope': fraction_record(envelope),
               'inside_descriptive_envelope': max(abs(left_error), abs(right_error)) <= envelope,
               'receipt': receipt}
        if label == 'candidate_occupancy':
            old = sequential_binary64([[0.0, 0.25], [0.0, 0.0]], A, b)
            stale = sum(old.omega[i] * A[i] for i in range(2))
            row['stale_occupancy_root'] = stale
            row['candidate_occupancy_required'] = stale != actual.root_forward
            if not row['candidate_occupancy_required']:
                raise AssertionError('candidate occupancy regression is ineffective')
        rows.append(row)

    K = [[0.0, 0.5], [0.0, 0.0]]
    base = encode(K, [0.25, -0.5], [0.5, 0.25])
    negatives = []
    def mutate(offset, fmt, value):
        raw = bytearray(base)
        struct.pack_into(fmt, raw, offset, value)
        return bytes(raw)
    controls = [
        ('bad_magic', b'BADMAGIC' + base[8:], 4294967295, 152, 152),
        ('short_input', base[:-1], 4294967295, 152, 152),
        ('support9', mutate(8, '<Q', 9), 4294967292, 152, 152),
        ('nan_advantage', mutate(528, '<d', float('nan')), 4294967292, 152, 152),
        ('inf_advantage', mutate(528, '<d', float('inf')), 4294967292, 152, 152),
        ('negative_k', mutate(24, '<d', -0.5), 4294967292, 152, 152),
        ('k_over_one', mutate(24, '<d', 1.125), 4294967292, 152, 152),
        ('nonzero_diagonal', mutate(16, '<d', 0.25), 4294967292, 152, 152),
        ('nonzero_lower', mutate(80, '<d', 0.25), 4294967292, 152, 152),
        ('negative_b', mutate(592, '<d', -0.25), 4294967292, 152, 152),
        ('short_output', base, 4294967293, 151, 152),
        ('short_workspace', base, 4294967293, 152, 151),
        ('arithmetic_overflow', encode([[0.0, 1.0], [0.0, 0.0]],
           [sys.float_info.max, sys.float_info.max], [0.5, 0.25]), 4294967291, 152, 152),
    ]
    for label, payload, expected_code, capacity, workspace in controls:
        receipt, raw = execute(label, payload, capacity, workspace)
        if receipt['core_u32'] != expected_code or raw != b'\xa5' * capacity:
            raise AssertionError({'refusal_failed': label, 'receipt': receipt, 'output': raw.hex()})
        negatives.append({'name': label, 'input_sha256': digest(payload), 'expected_core_u32': expected_code,
                          'output_untouched': True, 'receipt': receipt})

    fallback_count = [0]
    marker = object()
    def full_dp():
        fallback_count[0] += 1
        return marker
    def native_call(payload):
        receipt, raw = execute('adapter_real_native', payload)
        return receipt['core_u32'], raw
    over = [[0.0] * 9 for _ in range(9)]
    if solve_optional(over, [0.0] * 9, [0.0] * 9, native_call, full_dp) is not marker:
        raise AssertionError('capacity fallback did not preserve caller result')
    if solve_optional([[0.0, 1.0], [0.0, 0.0]], [sys.float_info.max] * 2,
                      [0.5, 0.25], native_call, full_dp) is not marker:
        raise AssertionError('arithmetic fallback did not preserve caller result')
    if fallback_count != [2]:
        raise AssertionError('fallback execution count changed')
    if digest(image.read_bytes()) != args.image_sha256:
        raise AssertionError('image changed during observations')
    report = {'schema': 'hepta.runtime.first-hit-influence.native-functional.v1',
              'status': 'BOUNDED_NATIVE_FUNCTIONAL_PASS', 'native_kernel_executed': True,
              'hepta_commit': '2d69147fba56a459417a461ac4fb9e2bdcd40bf3',
              'kernel_sha256': args.image_sha256, 'valid_cases': rows, 'refusal_controls': negatives,
              'valid_case_count': len(rows), 'refusal_control_count': len(negatives),
              'fallback_calls': fallback_count[0], 'original_child_limits_modified': False,
              'python_reference_is_native': False, 'cold_qualified': False,
              'whole_native_delivery_qualified': False, 'trading_qualified': False,
              'new_scientific_acceptance_gate': False}
    with (output / 'OBSERVATION.json').open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps({k: report[k] for k in ('status', 'valid_case_count', 'refusal_control_count',
        'fallback_calls', 'native_kernel_executed', 'cold_qualified')}, sort_keys=True))


if __name__ == '__main__':
    main()
