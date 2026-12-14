"""Only new 9D/batched numeric and refusal checks; no scalar arithmetic rerun."""
from __future__ import annotations

import argparse
import datetime
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import struct
import time

os.environ.setdefault('OPENBLAS_NUM_THREADS', '1')
os.environ.setdefault('OMP_NUM_THREADS', '1')
import numpy as np

from api import NativeLDLT9, packet, sha
from contract import INPUT_BYTES, OUTPUT_BYTES, SCRATCH_BYTES, INVALID, NOT_POSITIVE, ARITHMETIC

HERE = Path(__file__).resolve().parent
SEED = 2026121424
BACKWARD_LIMIT = 2e-13
FORWARD_FLOOR = 5e-12
FORWARD_CONDITION_MULTIPLIER = 64


def problems():
    rng = np.random.default_rng(SEED)
    cases = []
    for i in range(12):
        features = rng.normal(size=(17 + 7 * i, 9))
        features[:, -1] = 1.
        a = features.T @ features / len(features)
        a = (a + a.T) * .5 + np.eye(9) * .001
        b = rng.normal(size=(9, 10))
        cases.append((f'affine_design_{i}', a, b))
    for exponent in (-200, 0, 200):
        scale = 10. ** exponent
        for condition in (1., 1e6, 1e10):
            q, _ = np.linalg.qr(rng.normal(size=(9, 9)))
            a = q @ np.diag(np.geomspace(1. / condition, 1., 9)) @ q.T
            a = (a + a.T) * .5 * scale
            b = rng.normal(size=(9, 10)) * scale
            cases.append((f'scale_{exponent}_condition_{condition:g}', a, b))
    vector = np.arange(1., 10.)
    cases.append(('rank_one_plus_ridge', np.outer(vector, vector) + np.eye(9) * .001,
                  rng.normal(size=(9, 10))))
    cases.append(('subnormal_diagonal', np.eye(9) * 1e-310,
                  np.arange(1., 91.).reshape(9, 10) * 1e-310))
    a = np.eye(9); a[8, 0] = -0.; a[0, 8] = 0.
    b = np.zeros((9, 10)); b[:, 1:] = np.arange(1., 82.).reshape(9, 9)
    cases.append(('signed_zero_and_ten_distinct_rhs', a, b))
    return cases


def hardware_ldlt(a, b):
    # A sequential hardware-binary64 order check complements the independent
    # NumPy LU/Cholesky and exact-rational residual comparisons.
    lower = [[0.] * 9 for _ in range(9)]
    diagonal = [0.] * 9
    for i in range(9):
        for j in range(i):
            subtotal = 0.
            for k in range(j):
                subtotal = subtotal + (lower[i][k] * diagonal[k]) * lower[j][k]
            lower[i][j] = (float(a[i, j]) - subtotal) / diagonal[j]
        subtotal = 0.
        for k in range(i):
            subtotal = subtotal + (lower[i][k] * diagonal[k]) * lower[i][k]
        diagonal[i] = float(a[i, i]) - subtotal
        if not diagonal[i] > 0:
            raise ArithmeticError('hardware reference nonpositive pivot')
        lower[i][i] = 1.
    x = np.empty((9, 10))
    for h in range(10):
        y = [0.] * 9
        for i in range(9):
            subtotal = 0.
            for k in range(i):
                subtotal = subtotal + lower[i][k] * y[k]
            y[i] = float(b[i, h]) - subtotal
            x[i, h] = y[i] / diagonal[i]
        for i in reversed(range(9)):
            subtotal = 0.
            for k in range(i + 1, 9):
                subtotal = subtotal + lower[k][i] * float(x[k, h])
            x[i, h] = float(x[i, h]) - subtotal
    return x


def exact_backward_error(a, x, b):
    af = [[Fraction(float(v)) for v in row] for row in a]
    xf = [[Fraction(float(v)) for v in row] for row in x]
    bf = [[Fraction(float(v)) for v in row] for row in b]
    anorm = max(sum(abs(v) for v in row) for row in af)
    result = []
    for h in range(10):
        residual = max(abs(sum(af[i][k] * xf[k][h] for k in range(9)) - bf[i][h]) for i in range(9))
        denominator = anorm * max(abs(xf[i][h]) for i in range(9)) + max(abs(bf[i][h]) for i in range(9))
        result.append(Fraction(0) if not denominator and not residual else residual / denominator)
    return max(result)


def refusal_cases():
    good = packet(np.eye(9), np.ones((9, 10)))
    cases = [
        ('short_input', good[:-1], OUTPUT_BYTES, SCRATCH_BYTES, INVALID),
        ('long_input', good + b'x', OUTPUT_BYTES, SCRATCH_BYTES, INVALID),
        ('short_output', good, OUTPUT_BYTES - 1, SCRATCH_BYTES, INVALID),
        ('long_output', good, OUTPUT_BYTES + 1, SCRATCH_BYTES, INVALID),
        ('short_scratch', good, OUTPUT_BYTES, SCRATCH_BYTES - 1, INVALID),
        ('long_scratch', good, OUTPUT_BYTES, SCRATCH_BYTES + 1, INVALID)]
    for index in range(INPUT_BYTES // 8):
        for label, special in [('nan', math.nan), ('positive_inf', math.inf), ('negative_inf', -math.inf)]:
            raw = bytearray(good)
            struct.pack_into('<d', raw, index * 8, special)
            cases.append((f'nonfinite_word_{index}_{label}', bytes(raw), OUTPUT_BYTES, SCRATCH_BYTES, INVALID))
    for i in range(9):
        for j in range(i):
            a = np.eye(9); a[i, j] = 1e-100
            cases.append((f'asymmetry_{i}_{j}', packet(a, np.ones((9, 10))), OUTPUT_BYTES, SCRATCH_BYTES, INVALID))
    for index in (0, 8):
        for value in (0., -1.):
            a = np.eye(9); a[index, index] = value
            cases.append((f'nonpositive_pivot_{index}_{value}', packet(a, np.ones((9, 10))), OUTPUT_BYTES, SCRATCH_BYTES, NOT_POSITIVE))
    a = np.eye(9); a[0, 0] = 5e-324; a[0, 1] = a[1, 0] = 1.
    cases.append(('factor_division_overflow', packet(a, np.ones((9, 10))), OUTPUT_BYTES, SCRATCH_BYTES, ARITHMETIC))
    a = np.eye(9); a[0, 1] = a[1, 0] = 1.4e154
    cases.append(('factor_product_overflow', packet(a, np.ones((9, 10))), OUTPUT_BYTES, SCRATCH_BYTES, ARITHMETIC))
    for rhs in (0, 9):
        b = np.zeros((9, 10)); b[8, rhs] = 1.
        cases.append((f'solution_overflow_rhs_{rhs}', packet(np.eye(9) * 5e-324, b), OUTPUT_BYTES, SCRATCH_BYTES, ARITHMETIC))
    a = np.eye(9); a[1, 1] = 2.; a[0, 1] = a[1, 0] = 1.
    b = np.zeros((9, 10)); b[0, 9] = -1e308; b[1, 9] = 1e308
    cases.append(('last_rhs_forward_subtraction_overflow', packet(a, b), OUTPUT_BYTES, SCRATCH_BYTES, ARITHMETIC))
    return cases


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--target', required=True, type=Path)
    ap.add_argument('--protocol', type=Path, default=HERE / 'PROTOCOL_FROZEN.json')
    ap.add_argument('--output', type=Path, default=HERE / 'evidence/qualification.json')
    args = ap.parse_args()
    protocol = json.loads(args.protocol.read_bytes())
    for name, expected in protocol['source_sha256'].items():
        if sha((HERE / name).read_bytes()) != expected:
            raise ValueError('frozen source differs: ' + name)
    cases = problems()
    if [sha(packet(a, b)) for _, a, b in cases] != protocol['qualification_packet_sha256']:
        raise ValueError('qualification fixtures differ from frozen inputs')
    if len(refusal_cases()) != protocol['refusal_cases']:
        raise ValueError('refusal qualification changed')
    solver = NativeLDLT9(args.target, expected_build_sha256=protocol['build_receipt_sha256'],
                        expected_image_sha256=protocol['native_image_sha256'])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    started_record = dict(schema='wsp24-native-qualification-start-v1',
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        protocol_sha256=sha(args.protocol.read_bytes()), native_image_sha256=protocol['native_image_sha256'])
    with args.output.with_name('QUALIFICATION_STARTED.json').open('x') as f:
        json.dump(started_record, f, indent=2, sort_keys=True); f.write('\n')
    started = time.perf_counter()
    records = []
    for label, a, b in cases:
        wire = packet(a, b)
        x, output = solver.solve(wire)
        code, alternate = solver.raw(wire, scratch_fill=0x3c)
        if code != OUTPUT_BYTES or alternate != output:
            raise AssertionError('scratch initialization affected result')
        hardware = hardware_ldlt(a, b)
        if hardware.T.astype('<f8').tobytes() != output:
            raise AssertionError('ordered hardware arithmetic differs: ' + label)
        scale = np.max(np.abs(a))
        an, bn = a / scale, b / scale
        lu = np.linalg.solve(an, bn)
        chol = np.linalg.cholesky(an)
        cholesky = np.linalg.solve(chol.T, np.linalg.solve(chol, bn))
        errors = {name: exact_backward_error(a, value, b) for name, value in
                  [('hia', x), ('numpy_lu', lu), ('numpy_cholesky', cholesky)]}
        if any(value > Fraction(BACKWARD_LIMIT) for value in errors.values()):
            raise AssertionError(('exact backward error', label, errors))
        condition = float(np.linalg.cond(an))
        forward_limit = max(FORWARD_FLOOR, condition * np.finfo(float).eps * FORWARD_CONDITION_MULTIPLIER)
        relative = float(np.max(np.abs(x - lu)) / max(np.max(np.abs(lu)), np.finfo(float).tiny))
        if not math.isfinite(relative) or relative > forward_limit:
            raise AssertionError(('condition scaled forward error', label, relative, forward_limit))
        records.append(dict(case=label, condition_number_2=condition,
            exact_rational_backward_error={name: str(value) for name, value in errors.items()},
            backward_error={name: float(value) for name, value in errors.items()},
            relative_difference_numpy_lu=relative, forward_limit=forward_limit,
            input_sha256=sha(wire), output_sha256=sha(output),
            ordered_hardware_binary64_bitwise_equal=True, scratch_initialization_independent=True))
    for label, wire, out_size, scratch_size, expected in refusal_cases():
        code, output = solver.raw(wire, out_size=out_size, scratch_size=scratch_size)
        if code != expected or output != bytes([0x5a]) * out_size:
            raise AssertionError(('refusal or output mutation', label, code, expected))
    report = dict(schema='wsp24-native-9d-qualification-v1', status='pass',
        protocol_sha256=sha(args.protocol.read_bytes()), build_receipt_sha256=protocol['build_receipt_sha256'],
        native_image_sha256=protocol['native_image_sha256'], source_sha256=protocol['source_sha256'],
        matrix_cases=records, matrices=len(records), right_hand_sides=len(records)*10,
        refusals=len(refusal_cases()), every_refusal_preserved_output=True,
        late_rhs_failure_preserved_all_output=True, input_never_modified=True,
        new_scalar_arithmetic_reruns=0, elapsed_seconds=time.perf_counter()-started,
        numpy=np.__version__, scope='Generated 9D/batch numerical qualification; not model efficacy or new task observations',
        claims=dict(actual_hia_execution=True, exact_parameter_equivalence_numpy=False,
                    model_quality_improvement=False, formal_stability_proof=False))
    with args.output.open('x') as f:
        json.dump(report, f, indent=2, sort_keys=True, allow_nan=False); f.write('\n')
    print(json.dumps({k:report[k] for k in ('status','matrices','right_hand_sides','refusals','new_scalar_arithmetic_reruns','elapsed_seconds')}))


if __name__ == '__main__':
    main()
