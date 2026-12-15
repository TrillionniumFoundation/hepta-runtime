"""V2 adds actual option/model readback before the single LP/QP run."""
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
RUN_CALLS = 0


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
    if c.ndim != 1 or c.size == 0:
        raise ValueError('Objective must be a nonempty vector')
    n = len(c)
    if a.shape[1] != n or lo.shape != (a.shape[0],) or cl.shape != (n,) or cu.shape != (n,):
        raise ValueError('Dimension mismatch')
    if not (np.isfinite(c).all() and np.isfinite(a.data).all() and np.isfinite(lo).all()):
        raise ValueError('Non-finite objective/matrix/row bound')
    if (np.isnan(cl).any() or np.isnan(cu).any() or np.any(cl > cu)
            or np.isposinf(cl).any() or np.isneginf(cu).any()):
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
    readback = validate_readback(h, lp, a, c, lo, cl, cu, opts, identity_hessian)
    wall, cpu = time.perf_counter(), time.process_time()
    global RUN_CALLS
    RUN_CALLS += 1
    run_status = h.run()
    elapsed = dict(wall_seconds=time.perf_counter()-wall, cpu_seconds=time.process_time()-cpu)
    s, info, status = h.getSolution(), h.getInfo(), h.getModelStatus()
    finite_or_none = lambda v: float(v) if np.isfinite(v) else None
    vectors = {'col_value': list(s.col_value), 'row_dual': list(s.row_dual),
               'col_dual': list(s.col_dual)}
    shapes_valid = (len(vectors['col_value']) == n and len(vectors['col_dual']) == n
                    and len(vectors['row_dual']) == len(lo))
    vectors_finite = all(np.isfinite(v).all() for v in vectors.values())
    vectors = {key: [finite_or_none(v) for v in values]
               for key, values in vectors.items()}
    return dict(profile=p, options=opts, model_readback=readback, run_calls=1, run_status=str(run_status),
                model_status=str(status), optimal_status=status == hcore.HighsModelStatus.kOptimal,
                value_valid=bool(s.value_valid), dual_valid=bool(s.dual_valid),
                info_valid=bool(info.valid), returned_vector_shapes_valid=shapes_valid,
                returned_vectors_finite=bool(vectors_finite), **vectors,
                objective=finite_or_none(info.objective_function_value),
                primal_infeasibility=finite_or_none(info.max_primal_infeasibility),
                dual_infeasibility=finite_or_none(info.max_dual_infeasibility),
                simplex_iterations=int(info.simplex_iteration_count),
                qp_iterations=int(info.qp_iteration_count), identity_hessian=bool(identity_hessian),
                exact_certificate=False, **elapsed)


def _same_words(actual, expected, name):
    aa=np.asarray(actual,dtype=np.float64); ee=np.asarray(expected,dtype=np.float64)
    if aa.shape!=ee.shape or not np.array_equal(aa.view(np.uint64),ee.view(np.uint64)):
        raise RuntimeError('Actual model readback mismatch: '+name)


def validate_readback(h, lp, a, c, lo, cl, cu, opts, identity_hessian):
    values={}
    for name,expected in opts.items():
        status,actual=h.getOptionValue(name); _ok(status,'getOptionValue '+name)
        if type(actual)!=type(expected) or actual!=expected:
            raise RuntimeError('Actual option readback mismatch: '+name)
        values[name]=actual
    model=h.getModel(); m=model.lp_; matrix=m.a_matrix_
    if m.num_col_!=len(c) or m.num_row_!=len(lo): raise RuntimeError('Readback dimensions')
    if m.sense_!=hcore.ObjSense.kMinimize or m.offset_!=0.: raise RuntimeError('Readback objective sense/offset')
    for actual,expected,name in [(m.col_cost_,c,'cost'),(m.col_lower_,cl,'column lower'),
                                (m.col_upper_,cu,'column upper'),(m.row_lower_,lo,'row lower'),
                                (m.row_upper_,np.full(len(lo),np.inf),'row upper'),
                                (matrix.value_,a.data,'CSC values')]:
        _same_words(actual,expected,name)
    if matrix.format_!=hcore.MatrixFormat.kColwise or matrix.num_col_!=len(c) or matrix.num_row_!=len(lo):
        raise RuntimeError('Readback CSC shape/format')
    if not np.array_equal(matrix.start_,a.indptr) or not np.array_equal(matrix.index_,a.indices):
        raise RuntimeError('Readback CSC indices')
    q=model.hessian_
    if identity_hessian:
        if q.dim_!=len(c) or q.format_!=hcore.HessianFormat.kTriangular:
            raise RuntimeError('Readback Hessian shape/format')
        if not np.array_equal(q.start_,np.arange(len(c)+1)) or not np.array_equal(q.index_,np.arange(len(c))):
            raise RuntimeError('Readback Hessian diagonal structure')
        _same_words(q.value_,np.ones(len(c)),'Hessian diagonal')
    elif q.dim_!=0 or len(q.value_)!=0:
        raise RuntimeError('Unexpected LP Hessian')
    digest=hashlib.sha256()
    for array in (c,cl,cu,lo,np.full(len(lo),np.inf),a.indptr.astype('<i4'),a.indices.astype('<i4'),a.data):
        digest.update(np.asarray(array).tobytes())
    return dict(passed=True,actual_options=values,objective_sense='minimize',objective_offset=0.,
                matrix_shape=list(a.shape),matrix_nonzeros=int(a.nnz),actual_matrix_bundle_sha256=digest.hexdigest(),
                hessian='exact identity' if identity_hessian else 'absent',hessian_dimension=int(q.dim_),
                checked_before_run=True)
