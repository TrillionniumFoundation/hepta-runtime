#!/usr/bin/env python3
"""Independently compare the Rust scalar core with Python's exact Fraction.

Only the two anonymous mathematical fixtures are public. Optional private
reports remain in the caller-selected output file and are never copied to the
qualification directory by this script. No trained parameters are changed.
"""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import subprocess


FIELDS = (
    'old_native_true_margin_upper', 'u_radius_upper', 'w_radius_upper',
    'editable_w_norm_upper', 'u_true_norm_upper', 'u_competitor_norm_upper',
    'phi_difference_norm_upper', 'old_true_logit_error_upper',
    'old_comp_logit_error_upper', 'new_true_logit_error_upper',
    'new_comp_logit_error_upper',
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def raw_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def f(value):
    return Fraction(int(value['numerator']), int(value['denominator']))


def encode(value):
    return {'numerator': str(value.numerator), 'denominator': str(value.denominator)}


def reference(row):
    x = {key: f(row[key]) for key in FIELDS}
    return (x['old_native_true_margin_upper']
            + x['w_radius_upper'] * x['phi_difference_norm_upper']
            + 2 * x['u_radius_upper'] * (x['editable_w_norm_upper'] + x['w_radius_upper'])
            * (x['u_true_norm_upper'] + x['u_competitor_norm_upper'])
            + sum(x[key] for key in FIELDS[-4:]))


def public_rows():
    values = [Fraction(-1, 2), Fraction(1, 10), Fraction(1, 100), Fraction(1, 20),
              Fraction(1), Fraction(1), Fraction(1), *[Fraction(1, 1000)] * 4]
    one = {key: encode(value) for key, value in zip(FIELDS, values)}
    one.update(row_index_1based=1, true_class=1, competitor=0)
    two = dict(one)
    two.update(row_index_1based=2, old_native_true_margin_upper=encode(Fraction(-1, 50)))
    assert reference(one) == Fraction(-231, 500)
    assert reference(two) == Fraction(9, 500)
    return [one, two]


def envelope(rows, source, evidence_bytes, bindings):
    certificate = {
        'schema': 'hepta.weight.two-layer-scalar-certificate.v1',
        'scope': 'frozen_train32_price_two_layer_cpu_f32_v1',
        'external_evidence_sha256': digest(evidence_bytes),
        'external_binding_record_sha256': digest(raw_json(bindings)),
        'witnesses': [{key: row[key] for key in
                       ('row_index_1based', 'true_class', 'competitor', *FIELDS)} for row in rows],
    }
    raw = raw_json(certificate)
    return {'certificate_json': raw.decode(), 'expected_certificate_sha256': digest(raw),
            'expected_checker_source_sha256': digest(source.read_bytes())}


def run(args):
    source = Path(__file__).with_name('src') / 'scalar_certificate.rs'
    if args.private_input:
        original = args.private_input.read_bytes()
        evidence = json.loads(original)
        rows = evidence['outward_certificate']['witnesses']
        bindings = evidence['bindings']
        kind = 'private supplied upper-bound scalars; no array, model, or execution requalification'
    else:
        rows = public_rows()
        bindings = {'kind': 'anonymous exact-fraction fixture'}
        original = raw_json({'rows': rows, 'bindings': bindings})
        kind = 'anonymous exact-fraction fixture'
    request = envelope(rows, source, original, bindings)
    if args.prepare_only:
        args.output.write_bytes(raw_json(request) + b'\n')
        print(json.dumps({'prepared': True, 'rows': len(rows), 'request_sha256': digest(raw_json(request)),
                          'contains_private_scalars': bool(args.private_input)}))
        return
    if args.response:
        result = json.loads(args.response.read_bytes())
        binary_sha = None
    else:
        if args.binary is None:
            raise ValueError('--binary or --response is required')
        process = subprocess.run([str(args.binary)], input=raw_json(request),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35)
        if process.returncode:
            raise RuntimeError(process.stderr.decode())
        result = json.loads(process.stdout)
        binary_sha = digest(args.binary.read_bytes())
    assert result['certificate_sha256'] == request['expected_certificate_sha256']
    assert result['checker_source_sha256'] == request['expected_checker_source_sha256']
    assert result['rows_checked'] == len(rows)
    for row, observed in zip(rows, result['rows']):
        expected = reference(row)
        assert observed['row_index_1based'] == row['row_index_1based']
        assert f(observed['exact_upper']) == expected
        if 'exact_upper' in row:
            assert f(row['exact_upper']) == expected
        assert observed['upper_is_strictly_negative'] == (expected < 0)
        assert observed['status'] == ('conditional_real_arithmetic_exclusion' if expected < 0 else 'indeterminate')
        assert observed['planning_hard_reject'] is False
    for key in ('planning_hard_reject', 'effect_authority', 'production_admission', 'unseen_task_value_guarantee'):
        assert result[key] is False
    assert result['binding_checks']['floating_point_envelope_verified'] is False
    report = {'schema': 'hepta.two-layer.scalar-cross-check.v1', 'status': 'passed', 'scope': kind,
              'source_sha256': request['expected_checker_source_sha256'], 'binary_sha256': binary_sha,
              'external_evidence_sha256': digest(original), 'rows_checked': len(rows),
              'exact_fraction_equal': len(rows), 'native_result': result,
              'effect_authority': False, 'planning_hard_reject': False}
    args.output.write_bytes(json.dumps(report, indent=2).encode() + b'\n')
    print(json.dumps({'status': 'passed', 'rows_checked': len(rows),
                      'conditional_exclusions': result['conditional_exclusions'],
                      'indeterminate_rows': result['indeterminate_rows'],
                      'planning_hard_reject': False}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--private-input', type=Path)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--response', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
