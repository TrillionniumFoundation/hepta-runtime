"""Exactly one HiGHS dual-simplex call for a frozen physical Q147 branch."""
from pathlib import Path
import json
import math
import os
import resource
import signal
import sys
import time
import traceback
import warnings

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from saved_bytes_io import Writer, need, sha
from runtime_contract import (bootstrap, owned_setup, source_checks, runtime_checks,
                              import_numeric, numerical_profile, Budget)


def main():
    os.umask(0o077)
    expected, matrix_sha = sys.argv[1:]
    p = bootstrap(expected)
    start, cpu = time.monotonic(), time.process_time()
    owned_setup(p, 'solver')
    out = ROOT / 'run/solver'
    out.mkdir(mode=0o700, exist_ok=False)
    writer = Writer(out, p['resources']['single_file_bytes'], p['resources']['solver_output_bytes'])
    writer.write('RUN_STARTED.json', {'event_key': p['event_key'], 'protocol_sha256': expected,
                 'pid': os.getpid(), 'matrix_sha256': matrix_sha})
    result = {'schema': 'wsp.sb-fixed-witness.solver-result.v1', 'event_key': p['event_key'],
              'protocol_sha256': expected, 'matrix_sha256': matrix_sha, 'status': 'FAILED',
              'optimizer_calls_attempted': 0, 'optimizer_calls_returned': 0, 'point': None,
              'numerical_status_is_not_a_mathematical_proof': True, 'quality_admission': False}
    budget = Budget(p, 'solver', start)
    phase = 'RUNTIME_AND_MATRIX'
    try:
        result['runtime_pins_before'] = runtime_checks(p)
        np = import_numeric(p, 'solver')
        import scipy
        from scipy.optimize import linprog
        from scipy.sparse import csr_array
        need(scipy.__version__ == '1.17.0' and
             Path(scipy.__file__).resolve().is_relative_to(ROOT / 'runtime_site_packages'),
             'actual SciPy source version/path')
        result['numeric_profile_before'] = numerical_profile(p, np)
        raw = (ROOT / 'run/MATRIX_MANIFEST.private.json').read_bytes()
        need(sha(raw) == matrix_sha, 'frozen matrix identity')
        matrix = json.loads(raw)
        need(matrix['shape'][1] == 148 and 294 <= matrix['shape'][0] <= 179491
             and len(matrix['bounds']) == 148 and matrix['objective_coordinate'] == 147,
             'frozen physical Q147 plus epigraph layout')
        buffers = {}
        for name in ('data', 'indices', 'indptr', 'rhs'):
            row = matrix['blobs'][name]
            path = ROOT / 'run' / row['path']
            need(path.resolve() == path and '..' not in Path(row['path']).parts, 'owned matrix path')
            raw = path.read_bytes()
            need(len(raw) == row['bytes'] and sha(raw) == row['sha256'], 'whole CSR buffer')
            buffers[name] = np.frombuffer(raw, dtype=row['dtype'])
            need(len(buffers[name]) == row['elements'], 'CSR extent')
        need(np.isfinite(buffers['data']).all() and np.isfinite(buffers['rhs']).all(), 'finite numerical rows')
        A = csr_array((buffers['data'], buffers['indices'], buffers['indptr']),
                      shape=tuple(matrix['shape']), copy=False)
        objective = np.zeros(148, dtype=np.float64)
        objective[147] = 1.
        need(p['solver']['method'] == 'highs-ds' and p['solver']['options']['time_limit'] == 60.
             and p['solver']['options']['maxiter'] == 5000 and p['solver']['options']['threads'] == 1,
             'one fixed solve budget')
        budget()
        phase = 'SOLE_NUMERICAL_SOLVE'
        result['optimizer_calls_attempted'] = 1
        writer.write('OPTIMIZER_INTENT.json', {'method': p['solver']['method'],
                     'options': p['solver']['options'], 'warm_start': False,
                     'bounds_from_frozen_matrix': True})
        solve_start, solve_cpu = time.monotonic(), time.process_time()
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter('always')
            solved = linprog(objective, A_ub=A, b_ub=buffers['rhs'],
                             bounds=matrix['bounds'], method=p['solver']['method'],
                             options=p['solver']['options'])
        result['optimizer_calls_returned'] = 1
        result['solver_CPU_seconds'] = time.process_time() - solve_cpu
        result['solver_wall_seconds'] = time.monotonic() - solve_start
        result['warnings'] = [{'category': w.category.__name__, 'message': str(w.message)} for w in captured]
        result.update(solver_status=int(solved.status), solver_success=bool(solved.success),
                      solver_message=str(solved.message), iterations=int(solved.nit))
        result['objective'] = float(solved.fun) if solved.fun is not None and math.isfinite(float(solved.fun)) else None
        phase = 'SAVE_FIRST_RETURNED_POINT'
        if solved.x is not None:
            point = np.asarray(solved.x, dtype='<f8')
            need(point.shape == (148,) and np.isfinite(point).all(), 'first complete finite point')
            result['point'] = {'path': 'point.f64.raw', **writer.raw_write('point.f64.raw', point.tobytes())}
        result['status'] = 'COMPLETE'
    except BaseException as error:
        result.update(status='FAILED', failed_phase=phase, error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            result['source_pins_after'] = source_checks(p)
            result['runtime_pins_after'] = runtime_checks(p)
            if 'np' in locals():
                result['numeric_profile_after'] = numerical_profile(p, np)
            budget()
        except BaseException as error:
            result.update(status='FAILED', terminal_identity_or_resource_error=repr(error))
        result.update(CPU_seconds=time.process_time() - cpu, wall_seconds=time.monotonic() - start,
                      peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                      final_receipt_serialization_excluded_from_cost=True,
                      no_model_or_DP_calls=True, artifacts_before_result=dict(writer.artifacts))
        pin = writer.write('RESULT.json', result, final=True)
        signal.alarm(0)
        print(json.dumps({'status': result['status'], 'result': pin}), flush=True)
    return 0 if result['status'] == 'COMPLETE' else 2


if __name__ == '__main__':
    raise SystemExit(main())

