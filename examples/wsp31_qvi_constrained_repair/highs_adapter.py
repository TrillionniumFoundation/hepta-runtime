"""Pinned HiGHS LP/QP adapter; solver output is never an exact certificate."""
from __future__ import annotations
import hashlib
import platform
import time
from pathlib import Path
import numpy as np
import scipy
from scipy.optimize._highspy import _core as hcore
from scipy.sparse import csc_matrix

EXPECTED_CORE_SHA256 = "7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e"
HIGHS_COMMIT = "222cce79a2bca866dbfbcd91b55da11336ae88f4"
OPTIONS = dict(output_flag=False, threads=1, parallel="off", random_seed=0,
               presolve="on", time_limit=30.0, primal_feasibility_tolerance=1e-9,
               dual_feasibility_tolerance=1e-9, small_matrix_value=1e-12)


def profile():
    h = hcore._Highs()
    return dict(python=platform.python_version(), numpy=np.__version__,
                scipy=scipy.__version__, highs=h.version(), highs_githash=h.githash(),
                core_sha256=hashlib.sha256(Path(hcore.__file__).read_bytes()).hexdigest(),
                machine=platform.machine(), system=platform.system())


def assert_profile():
    p = profile()
    if not (p['python'].startswith('3.12.') and p['numpy'] == '2.3.5'
            and p['scipy'] == '1.17.0' and p['highs'] == '1.8.0'
            and p['highs_githash'] == '222cce7'
            and p['core_sha256'] == EXPECTED_CORE_SHA256):
        raise RuntimeError(f"Unqualified numeric profile: {p}")
    return p


def _ok(status, action):
    if status != hcore.HighsStatus.kOk:
        raise RuntimeError(f'{action}: {status}')


def solve(c, matrix, row_lower, col_lower, col_upper, *, identity_hessian=False):
    """One run only. All rows have a lower bound; columns may be free or bounded.

    The QP objective is .5*x.T*x + c.T*x, without hidden scaling or a new ridge.
    Nonzero coefficients <= 1e-12 are refused before HiGHS can discard them.
    No actual checkpoint, data source or evaluation is loaded in this module.
    """
    p = assert_profile()
    c = np.asarray(c, dtype=np.float64)
    a = csc_matrix(matrix, dtype=np.float64, copy=True)
    a.sum_duplicates(); a.eliminate_zeros(); a.sort_indices()
    lo = np.asarray(row_lower, dtype=np.float64)
    cl = np.asarray(col_lower, dtype=np.float64)
    cu = np.asarray(col_upper, dtype=np.float64)
    n = len(c)
    if a.shape[1] != n or lo.shape != (a.shape[0],) or cl.shape != (n,) or cu.shape != (n,):
        raise ValueError('Dimension mismatch')
    if not (np.isfinite(c).all() and np.isfinite(a.data).all() and np.isfinite(lo).all()):
        raise ValueError('Non-finite objective/matrix/row bound')
    if np.isnan(cl).any() or np.isnan(cu).any() or np.any(cl > cu):
        raise ValueError('Invalid column bounds')
    if a.nnz and np.min(np.abs(a.data)) <= OPTIONS['small_matrix_value']:
        raise ValueError('Matrix entry would be discarded by the pinned solver')
    lp = hcore.HighsLp()
    lp.num_col_, lp.num_row_ = n, a.shape[0]
    lp.col_cost_, lp.col_lower_, lp.col_upper_ = c, cl, cu
    lp.row_lower_, lp.row_upper_ = lo, np.full(len(lo), np.inf)
    lp.a_matrix_.format_ = hcore.MatrixFormat.kColwise
    lp.a_matrix_.num_col_, lp.a_matrix_.num_row_ = n, a.shape[0]
    lp.a_matrix_.start_ = a.indptr.astype(np.int32)
    lp.a_matrix_.index_ = a.indices.astype(np.int32)
    lp.a_matrix_.value_ = a.data
    h = hcore._Highs()
    opts = dict(OPTIONS, solver='choose' if identity_hessian else 'simplex')
    for name, value in opts.items():
        _ok(h.setOptionValue(name, value), f'option {name}')
    _ok(h.passModel(lp), 'passModel')
    if identity_hessian:
        q = hcore.HighsHessian()
        q.dim_, q.format_ = n, hcore.HessianFormat.kTriangular
        q.start_, q.index_, q.value_ = np.arange(n+1, dtype=np.int32), np.arange(n, dtype=np.int32), np.ones(n)
        _ok(h.passHessian(q), 'passHessian')
    wall, cpu = time.perf_counter(), time.process_time()
    run_status = h.run()
    elapsed = dict(wall_seconds=time.perf_counter()-wall, cpu_seconds=time.process_time()-cpu)
    s, info, status = h.getSolution(), h.getInfo(), h.getModelStatus()
    finite_or_none = lambda v: float(v) if np.isfinite(v) else None
    return dict(profile=p, options=opts, run_calls=1, run_status=str(run_status),
                model_status=str(status), optimal_status=status == hcore.HighsModelStatus.kOptimal,
                value_valid=bool(s.value_valid), dual_valid=bool(s.dual_valid),
                col_value=list(s.col_value), row_dual=list(s.row_dual), col_dual=list(s.col_dual),
                objective=finite_or_none(info.objective_function_value),
                primal_infeasibility=finite_or_none(info.max_primal_infeasibility),
                dual_infeasibility=finite_or_none(info.max_dual_infeasibility),
                simplex_iterations=int(info.simplex_iteration_count),
                qp_iterations=int(info.qp_iteration_count), identity_hessian=bool(identity_hessian),
                exact_certificate=False, **elapsed)
