"""Small deterministic arithmetic fixtures, never real panel/model execution."""
from pathlib import Path
from datetime import datetime, timezone
import ast
import hashlib
import json
import math
import os
import sys
import time
from fractions import Fraction

ROOT = Path(__file__).resolve().parent
ORIGINAL = Path('/tmp/wsp-bd7197-root-recovery/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/verify.py')
ORIGINAL_SHA = '78318298de8ba51b706ff36e775aeb1afea5341b33a514be11796f6e4d38c33a'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(name, value):
    with (ROOT / name).open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


def main():
    protocol = json.loads((ROOT / 'FIXTURE_PROTOCOL.json').read_text())
    for name, expected in protocol['source_files'].items():
        assert sha((ROOT / name).read_bytes()) == expected
    source = ORIGINAL.read_bytes()
    assert sha(source) == ORIGINAL_SHA
    write('FIXTURE_INTENT.json', dict(protocol_sha256=sha((ROOT / 'FIXTURE_PROTOCOL.json').read_bytes()),
                                    automatic_retry=False, real_panel_rows=0))
    for name in ('OPENBLAS_NUM_THREADS', 'OMP_NUM_THREADS', 'MKL_NUM_THREADS', 'NUMEXPR_NUM_THREADS'):
        os.environ[name] = '1'
    if hasattr(os, 'sched_setaffinity'):
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    import numpy as np
    from dyadic_readout import make_stored_readout, GAMMA, TINY
    namespace = dict(F=Fraction.from_float, GAMMA=GAMMA, TINY=TINY)
    function = next(node for node in ast.parse(source).body
                    if isinstance(node, ast.FunctionDef) and node.name == 'stored_readout')
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(ORIGINAL), 'exec'), namespace)
    original = namespace['stored_readout']
    fields = {}
    fields['zero'] = np.zeros((2, 48), dtype='<f4')
    parent = np.zeros((2, 48), dtype='<f4'); parent[0, 0] = -1.; parent[1, 0] = 1.
    fields['parent'] = parent
    fields['dyadic_signed'] = np.asarray(
        [[((-1)**(i+r)) * (i+1) / 256 for i in range(48)] for r in range(2)], dtype='<f4')
    fields['wide_exponents'] = np.asarray(
        [[((-1)**(i+r)) * math.ldexp(1., [-149,-126,-100,-20,0,10,100,127][i % 8])
          for i in range(48)] for r in range(2)], dtype='<f4')
    largest = float(np.finfo(np.float32).max)
    fields['f32_extremes'] = np.asarray([[largest]*48, [-largest]*48], dtype='<f4')
    fields['f32_subnormal'] = np.asarray(
        [[((-1)**(i+r)) * math.ldexp(1., -149 + i % 24)
          for i in range(48)] for r in range(2)], dtype='<f4')
    designs = {
        'zeros': np.zeros(48, dtype='<f8'),
        'ones': np.ones(48, dtype='<f8'),
        'alternating': np.asarray([(-1.)**i for i in range(48)]),
        'near_one': np.asarray([1. + (i-24) * math.ldexp(1., -48) for i in range(48)]),
        'small_exponents': np.asarray([(-1.)**i * math.ldexp(1., [-1074,-1022,-149,-20,-1,0][i % 6]) for i in range(48)]),
        'wide_finite_exponents': np.asarray([(-1.)**i * math.ldexp(1., [-1074,-100,0,20,200,500][i % 6]) for i in range(48)])}
    accelerated = make_stored_readout(fields)
    snapshots = {name: field.tobytes() for name, field in fields.items()}
    rows = []
    started = time.monotonic()
    original_seconds = accelerated_seconds = 0.
    result = dict(schema='hepta.exact-dyadic-readout-fixture.v1', status='running',
                  utc=datetime.now(timezone.utc).isoformat(), numpy_version=np.__version__,
                  real_panel_rows=0, model_forwards=0, model_core_calls=0, native_calls=0,
                  gradient_steps=0, random_seed_draws=0, candidate_fits=0, rows=rows)
    try:
        for field_name, field in fields.items():
            for design_name, h in designs.items():
                observed = float(np.dot(field[1].astype(np.float64), h) - np.dot(field[0].astype(np.float64), h))
                assert math.isfinite(observed)
                t = time.perf_counter(); expected = original(field, h, observed); original_seconds += time.perf_counter()-t
                t = time.perf_counter(); actual = accelerated(field, h, observed); accelerated_seconds += time.perf_counter()-t
                assert actual == expected
                rows.append(dict(field=field_name, design=design_name, exact_score_equal=True,
                                 all_48_weight_differences_equal=True, bound_equal=True))
        rejection_checks = {}
        for name, function in [('original_outside_bound', original), ('dyadic_outside_bound', accelerated)]:
            try:
                function(fields['zero'], designs['zeros'], 1.)
            except AssertionError:
                rejection_checks[name] = True
            else:
                raise AssertionError(name)
        saved = fields['parent'][0, 0]
        try:
            fields['parent'][0, 0] = -.75
            try:
                accelerated(fields['parent'], designs['ones'], 0.)
            except ValueError:
                rejection_checks['mutated_prepared_field'] = True
            else:
                raise AssertionError('mutation must be rejected')
        finally:
            fields['parent'][0, 0] = saved
        try:
            accelerated(fields['parent'].copy(), designs['zeros'], 0.)
        except ValueError:
            rejection_checks['unregistered_object'] = True
        else:
            raise AssertionError('unregistered object must be rejected')
        assert all(field.tobytes() == snapshots[name] for name, field in fields.items())
        assert len(rows) == 36
        result.update(status='completed', equivalence_cases=36, exact_scalar_equalities=36*50,
                      original_readout_calls=37, dyadic_readout_calls=39, synthetic_float64_dots=72,
                      all_fixture_field_bytes_restored=True, rejection_checks=rejection_checks,
                      timing_scope='single synthetic grid, diagnostic only; not panel performance proof',
                      original_readout_seconds=original_seconds, dyadic_readout_seconds=accelerated_seconds)
    except BaseException as exc:
        result.update(status='failed', error=type(exc).__name__+': '+str(exc))
        raise
    finally:
        result['elapsed_seconds'] = time.monotonic()-started
        write('FIXTURE_RESULT.json', result)
        print(json.dumps({k:v for k,v in result.items() if k!='rows'}), flush=True)


if __name__ == '__main__':
    main()
