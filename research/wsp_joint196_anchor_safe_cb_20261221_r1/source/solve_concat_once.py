"""The sole numerical solver process; one HiGHS dual-simplex call, no retry."""
from pathlib import Path
import hashlib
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
from concat_runtime import bootstrap, owned_setup, runtime_checks, source_checks, local_pin, Budget, need, sha
from saved_bytes_io import Writer


def main():
    os.umask(0o077)
    expected, matrix_sha = sys.argv[1:]
    p = bootstrap(expected)
    started, cpu = time.monotonic(), time.process_time()
    owned_setup(p, 'solver')
    out = ROOT / 'run/solver'
    out.mkdir(mode=0o700, exist_ok=False)
    writer = Writer(out, p['resources']['single_file_bytes'], p['resources']['solver_output_bytes'])
    writer.write('RUN_STARTED.json', {'event_key': p['event_key'], 'protocol_sha256': expected,
                                     'pid': os.getpid(), 'parent_pid': os.getppid(), 'matrix_sha256': matrix_sha})
    result = {'schema': 'hepta.anchor-safe-CB.numerical-result.v1', 'event_key': p['event_key'],
              'protocol_sha256': expected, 'matrix_sha256': matrix_sha, 'status': 'FAILED',
              'optimizer_calls_attempted': 0, 'optimizer_calls_returned': 0, 'quality_admission': False,
              'numerical_status_is_not_a_mathematical_proof': True, 'point': None, 'marginals': None}
    phase = 'RUNTIME_AND_MATRIX_IDENTITY'
    budget = Budget(p, 'solver', started)
    try:
        result['runtime_pin_checks_before'] = runtime_checks(p)
        matrix_path = ROOT / 'run/MATRIX_MANIFEST.private.json'
        raw = matrix_path.read_bytes()
        need(sha(raw) == matrix_sha, 'compiled matrix manifest identity')
        matrix = json.loads(raw)
        need(type(matrix['shape']) is list and len(matrix['shape']) == 2
             and type(matrix['shape'][0]) is int and 299 <= matrix['shape'][0] <= 210428
             and matrix['shape'][1] == 149 and matrix['all_299_normalization_rows_explicit'] is True, 'fixed C_B dimension bounds')
        total_rows = matrix['shape'][0]
        # Read package source, not an unrelated existing bytecode cache.
        sys.pycache_prefix = str(ROOT / 'numeric-empty-pycache')
        need(not Path(sys.pycache_prefix).exists() and sys.dont_write_bytecode, 'empty no-write numeric cache namespace')
        sys.path.insert(0, p['numeric_site_packages'])
        import numpy as np
        import scipy
        from scipy.optimize import linprog
        from scipy.sparse import csr_array
        need(np.__version__ == '2.3.5' and scipy.__version__ == '1.17.0', 'actual imported numeric versions')
        need(Path(np.__file__).resolve().is_relative_to(Path(p['numeric_site_packages']) / 'numpy')
             and Path(scipy.__file__).resolve().is_relative_to(Path(p['numeric_site_packages']) / 'scipy'), 'actual imported package paths')
        buffers = {}
        for name in ('data', 'indices', 'indptr', 'rhs'):
            row = matrix['blobs'][name]
            path = ROOT / 'run' / row['path']
            content = path.read_bytes()
            need(len(content) == row['bytes'] and sha(content) == row['sha256'], 'complete frozen matrix buffer')
            buffers[name] = np.frombuffer(content, dtype=row['dtype'])
            need(len(buffers[name]) == row['elements'], 'matrix buffer extent')
        need(np.isfinite(buffers['data']).all() and np.isfinite(buffers['rhs']).all(), 'finite numerical matrix')
        A = csr_array((buffers['data'], buffers['indices'], buffers['indptr']), shape=(total_rows, 149), copy=False)
        objective = np.zeros(149, dtype=np.float64)
        objective[148] = -1.
        need(p['solver']['method'] == 'highs-ds' and p['solver']['options']['time_limit'] == 60.
             and p['solver']['options']['maxiter'] == 5000 and p['solver']['options']['threads'] == 1,
             'one fixed dual-simplex call budget')
        budget()
        phase = 'ONE_NUMERICAL_LP'
        result['optimizer_calls_attempted'] = 1
        writer.write('OPTIMIZER_INTENT.json', {'method': p['solver']['method'], 'options': p['solver']['options'],
                                             'warm_start': False, 'all_variable_bounds': [None, None]})
        solve_start, solve_cpu = time.monotonic(), time.process_time()
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter('always')
            solved = linprog(objective, A_ub=A, b_ub=buffers['rhs'], bounds=[(None, None)] * 149,
                             method=p['solver']['method'], options=p['solver']['options'])
        result['optimizer_calls_returned'] = 1
        result['solver_wall_seconds'] = time.monotonic() - solve_start
        result['solver_CPU_seconds'] = time.process_time() - solve_cpu
        result['warnings'] = [{'category': str(w.category.__name__), 'message': str(w.message)} for w in captured]
        result['solver_status'] = int(solved.status)
        result['solver_success'] = bool(solved.success)
        result['solver_message'] = str(solved.message)
        result['iterations'] = int(solved.nit) if solved.nit is not None else None
        result['objective'] = float(solved.fun) if solved.fun is not None and math.isfinite(float(solved.fun)) else None
        phase = 'SAVE_FIRST_RETURNED_BYTES'
        if solved.x is not None:
            point = np.asarray(solved.x, dtype='<f8')
            need(point.shape == (149,) and np.isfinite(point).all(), 'complete finite returned point')
            result['point'] = {'path': 'point.f64.raw', **writer.raw_write('point.f64.raw', point.tobytes())}
            result['point_eta'] = float(point[148])
            result['point_t'] = float(point[147])
        margins = getattr(getattr(solved, 'ineqlin', None), 'marginals', None)
        if margins is not None:
            dual = np.asarray(margins, dtype='<f8')
            need(dual.shape == (total_rows,) and np.isfinite(dual).all(), 'complete finite returned dual')
            result['marginals'] = {'path': 'inequality_marginals.f64.raw',
                                   **writer.raw_write('inequality_marginals.f64.raw', dual.tobytes())}
        budget()
        result['status'] = 'COMPLETE'
    except BaseException as error:
        result.update(status='FAILED', failed_phase=phase, error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            result['source_pin_checks_after'] = source_checks(p)
            result['runtime_pin_checks_after'] = runtime_checks(p)
            need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= p['resources']['solver_RSS_bytes'],
                 'terminal observed solver peak RSS acceptance')
            need(time.monotonic() - started < p['resources']['solver_wall_seconds'], 'terminal fixed solver wall')
        except BaseException as error:
            result.update(status='FAILED', terminal_identity_or_resource_error=repr(error))
        result.update(wall_seconds=time.monotonic() - started, CPU_seconds=time.process_time() - cpu,
                      maximum_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                      affinity=sorted(os.sched_getaffinity(0)), no_model_or_DP_calls=True)
        result['artifacts_before_result'] = dict(writer.artifacts)
        identity = writer.write('RESULT.json', result, final=True)
        signal.alarm(0)
        print(json.dumps({'status': result['status'], 'optimizer_calls_attempted': result['optimizer_calls_attempted'],
                          'optimizer_calls_returned': result['optimizer_calls_returned'], 'result': identity}), flush=True)
    return 0 if result['status'] == 'COMPLETE' else 2


if __name__ == '__main__':
    raise SystemExit(main())
