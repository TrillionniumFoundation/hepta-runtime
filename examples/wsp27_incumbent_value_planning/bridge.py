"""Original-problem incumbent construction, exact storage audits and pinned HiGHS.

The preflight uses no optimizer. Exact rational policy claims remain separate
from toleranced feasibility of the original represented MILP.
"""
from fractions import Fraction as F
from pathlib import Path
from types import SimpleNamespace
import hashlib
import importlib
import json
import math
import sys
import time
import numpy as np
from scipy.optimize._highspy import _core as highs_core

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def references():
    loaded = {}
    for group, modules in (("wsp25", ("planner","run_planner")), ("wsp26", ("certificate","run_margin"))):
        folder = HERE/"vendor"/group
        sys.path.insert(0, str(folder))
        for name in modules:
            module = importlib.import_module(name)
            if Path(module.__file__).resolve() != (folder/(name+".py")).resolve():
                raise ValueError("reference module shadowed: "+name)
            loaded[name] = module
    return SimpleNamespace(planner=loaded["planner"], validator=loaded["run_planner"],
                           certificate=loaded["certificate"], margin=loaded["run_margin"])


def matrix_identity(problem):
    A = problem["constraints"].A
    identity = hashlib.sha256()
    for array in (A.data,A.indices,A.indptr,problem["c"],problem["integrality"],
                  problem["bounds"].lb,problem["bounds"].ub,
                  problem["constraints"].lb,problem["constraints"].ub):
        identity.update(np.asarray(array).tobytes())
    return identity.hexdigest()


def construct(problem, worlds, actual_delta, actions, exact_values):
    count = len(problem["c"])
    if len(actual_delta) != 147 or len(worlds) != len(problem["variable_map"]):
        raise ValueError("wrong original incumbent layout")
    if len(actions) != len(worlds) or len(exact_values) != len(worlds):
        raise ValueError("world witness count differs")
    exact, roles = [None]*count, [None]*count
    def put(index,value,role):
        if index < 0 or index >= count or exact[index] is not None:
            raise ValueError("duplicate or out-of-range variable assignment")
        exact[index], roles[index] = F(value), role
    for i,value in enumerate(actual_delta):
        put(i,value,"Q_delta")
    for wi,(world,mapping) in enumerate(zip(worlds,problem["variable_map"])):
        if len(actions[wi]) != len(world["action_map"]) or len(mapping["z"]) != len(actions[wi]):
            raise ValueError("state/action variable count differs")
        for si,(ids,z) in enumerate(zip(world["action_map"],mapping["z"])):
            if len(ids) != len(z) or int(actions[wi][si]) not in ids:
                raise ValueError("illegal chosen action or onehot extent")
            chosen = ids.index(int(actions[wi][si]))
            for local,index in enumerate(z):
                put(index,int(local==chosen),"onehot")
        if set(mapping["values"]) != set(exact_values[wi]):
            raise ValueError("point-law value identity differs")
        for law,indices in mapping["values"].items():
            values = exact_values[wi][law]
            if len(values) != len(indices):
                raise ValueError("point-law state extent differs")
            for index,value in zip(indices,values):
                put(index,value,"known_law_V")
    if any(value is None for value in exact):
        raise ValueError("incomplete original variable assignment")
    x = np.asarray([float(value) for value in exact],dtype=np.float64)
    if not np.isfinite(x).all():
        raise ValueError("nonfinite rounded incumbent coordinate")
    errors = [abs(F(float(value))-source) for value,source in zip(x,exact)]
    summary = dict(variables=count,assigned_once=True,
        role_counts={role:roles.count(role) for role in sorted(set(roles))},
        float_vector_sha256=sha(x.astype("<f8").tobytes()),
        semantic_exact_vector_sha256=sha(canonical([str(v) for v in exact]).encode()),
        rounded_coordinate_count=sum(bool(e) for e in errors),
        max_Q_delta_rounding_error_exact=str(max(errors[:147],default=F(0))),
        max_value_rounding_error_exact=str(max((e for e,r in zip(errors,roles) if r=="known_law_V"),default=F(0))),
        interpretation="actual semantic delta and exact policy V rounded once into the original float64 variable vector")
    return x, exact, summary


def audit_vector(problem, x, tolerance=F(1,100000000)):
    """Check every original bound, integer coordinate and represented row.

    Toleranced acceptance is not strict exact MILP feasibility. The second
    arithmetic path recomputes the represented A/x with exact Fractions.
    """
    tolerance = F(tolerance)
    if tolerance < 0:
        raise ValueError("negative audit tolerance")
    x = np.asarray(x,dtype=np.float64)
    c = np.asarray(problem["c"])
    A = problem["constraints"].A
    lo,hi = np.asarray(problem["constraints"].lb),np.asarray(problem["constraints"].ub)
    lb,ub = np.asarray(problem["bounds"].lb),np.asarray(problem["bounds"].ub)
    kinds = np.asarray(problem["integrality"])
    if x.shape != c.shape or A.shape != (len(lo),len(x)) or lo.shape != hi.shape or lb.shape != x.shape or ub.shape != x.shape:
        raise ValueError("original problem extents differ")
    if kinds.shape != x.shape or not np.isin(kinds,[0,1]).all():
        raise ValueError("this original problem allows only continuous/binary integer kinds")
    if not np.isfinite(x).all() or not np.isfinite(c).all() or not np.isfinite(A.data).all():
        raise ValueError("nonfinite incumbent/objective/matrix")
    if any(np.isnan(v).any() for v in (lo,hi,lb,ub)) or np.any(lo>hi) or np.any(lb>ub) or np.isposinf(lo).any() or np.isposinf(lb).any() or np.isneginf(hi).any() or np.isneginf(ub).any():
        raise ValueError("invalid original row or variable bounds")
    activities = A @ x
    if not np.isfinite(activities).all():
        raise ValueError("nonfinite represented row activity")
    row_float = float(max(0.,np.max(lo-activities,initial=0.),np.max(activities-hi,initial=0.)))
    bound_float = float(max(0.,np.max(lb-x,initial=0.),np.max(x-ub,initial=0.)))
    integer_float = float(np.max(abs(x[kinds==1]-np.rint(x[kinds==1])),initial=0.))
    exact_x = [F(float(v)) for v in x]
    bound_bad,integer_bad,row_bad = [],[],[]
    exact_bound = exact_integer = exact_row = rounding = F(0)
    for j,v in enumerate(exact_x):
        for side,bound in (("lower",lb[j]),("upper",ub[j])):
            if not math.isfinite(float(bound)):
                continue
            violation = F(float(bound))-v if side=="lower" else v-F(float(bound))
            if violation > 0:
                bound_bad.append(dict(variable=j,side=side,violation_exact=str(violation)))
                exact_bound = max(exact_bound,violation)
        if kinds[j] == 1:
            violation = abs(v-round(v))
            if violation:
                integer_bad.append(dict(variable=j,violation_exact=str(violation)))
                exact_integer = max(exact_integer,violation)
    csr = A.tocsr()
    for i in range(A.shape[0]):
        activity = sum((F(float(csr.data[k]))*exact_x[int(csr.indices[k])]
                        for k in range(csr.indptr[i],csr.indptr[i+1])),F(0))
        rounding = max(rounding,abs(activity-F(float(activities[i]))))
        for side,bound in (("lower",lo[i]),("upper",hi[i])):
            if not math.isfinite(float(bound)):
                continue
            violation = F(float(bound))-activity if side=="lower" else activity-F(float(bound))
            if violation > 0:
                row_bad.append(dict(row=i,side=side,violation_exact=str(violation)))
                exact_row = max(exact_row,violation)
    exact_objective = sum((F(float(a))*v for a,v in zip(c,exact_x)),F(0))
    exact_max = max(exact_row,exact_bound,exact_integer)
    float_max = max(row_float,bound_float,integer_float)
    report = dict(schema="wsp27-original-encoded-incumbent-audit-v1",
        variables=len(x),constraints=A.shape[0],binary_coordinates=int(np.count_nonzero(kinds==1)),
        matrix_bundle_sha256=matrix_identity(problem),float_vector_sha256=sha(x.astype("<f8").tobytes()),
        tolerance_exact=str(tolerance),
        floating_row_violation_max=row_float,floating_bound_violation_max=bound_float,
        floating_integrality_violation_max=integer_float,
        exact_stored_row_violation_max=str(exact_row),exact_stored_bound_violation_max=str(exact_bound),
        exact_stored_integrality_violation_max=str(exact_integer),
        exact_positive_row_violation_count=len(row_bad),exact_positive_bound_violation_count=len(bound_bad),
        exact_noninteger_coordinate_count=len(integer_bad),
        max_host_activity_rounding_difference_exact=str(rounding),
        exact_stored_objective=str(exact_objective),floating_objective=float(c@x),
        within_declared_warmstart_tolerance=bool(exact_max<=tolerance and float_max<=float(tolerance)),
        strict_exact_encoded_primal_feasible=exact_max==0,
        exact_semantic_policy_certificate_separate=True,
        interpretation="all represented matrix/variable rows checked; <=1e-8 is an input gate, not exact global MILP optimality")
    details = dict(exact_positive_row_violations=row_bad,
        exact_positive_bound_violations=bound_bad,exact_noninteger_coordinates=integer_bad)
    return report,details


def backend_identity():
    solver = highs_core._Highs()
    defaults = highs_core.HighsOptions()
    names = ("mip_abs_gap","mip_feasibility_tolerance","primal_feasibility_tolerance",
             "threads","parallel","random_seed")
    binary = Path(highs_core.__file__)
    return dict(module="scipy.optimize._highspy._core",module_filename=binary.name,
        module_bytes=binary.stat().st_size,module_sha256=sha(binary.read_bytes()),
        highs_version=solver.version(),highs_git_hash=solver.githash(),
        preserved_defaults={name:getattr(defaults,name) for name in names})


def warm_solve(problem, start, options, expected_backend, before_run=None):
    """One pinned backend run, same represented problem and a complete seed.

    Construction and the preflight gate are external. No incumbent repair,
    objective constraint, additional solve, or changed numerical tolerance.
    """
    observed = backend_identity()
    if observed != expected_backend:
        raise ValueError("pinned bundled HiGHS identity or defaults differ")
    identity = matrix_identity(problem)
    start = np.asarray(start,dtype=np.float64)
    if start.shape != problem["c"].shape or not np.isfinite(start).all():
        raise ValueError("invalid full start vector")
    A = problem["constraints"].A
    if A.format != "csc" or A.shape[1] != len(start):
        raise ValueError("original columnwise matrix required")
    if A.indices.dtype != np.int32 or A.indptr.dtype != np.int32:
        raise ValueError("original fixed CSC index width differs")
    lp = highs_core.HighsLp()
    lp.num_col_,lp.num_row_ = A.shape[1],A.shape[0]
    lp.a_matrix_.num_col_,lp.a_matrix_.num_row_ = A.shape[1],A.shape[0]
    lp.a_matrix_.format_ = highs_core.MatrixFormat.kColwise
    lp.col_cost_ = problem["c"]
    lp.col_lower_,lp.col_upper_ = problem["bounds"].lb,problem["bounds"].ub
    lp.row_lower_,lp.row_upper_ = problem["constraints"].lb,problem["constraints"].ub
    lp.a_matrix_.start_,lp.a_matrix_.index_,lp.a_matrix_.value_ = A.indptr,A.indices,A.data
    lp.integrality_ = [highs_core.HighsVarType(int(v)) for v in problem["integrality"]]
    lp.sense_,lp.offset_ = highs_core.ObjSense.kMinimize,0.0
    solver = highs_core._Highs()
    settings = highs_core.HighsOptions()
    if set(options) != {"time_limit","mip_rel_gap","mip_max_nodes","presolve","log_to_console"}:
        raise ValueError("only the five original option mappings are allowed")
    for name,value in options.items():
        setattr(settings,name,value)
    option_status = solver.passOptions(settings)
    if option_status != highs_core.HighsStatus.kOk:
        raise RuntimeError("bundled HiGHS rejected original options: "+str(option_status))
    model_status = solver.passModel(lp)
    if model_status != highs_core.HighsStatus.kOk:
        raise RuntimeError("bundled HiGHS rejected original model: "+str(model_status))
    loaded = solver.getLp()
    matrix = loaded.a_matrix_
    checks = [
        (loaded.col_cost_,problem["c"],np.float64),(loaded.col_lower_,problem["bounds"].lb,np.float64),
        (loaded.col_upper_,problem["bounds"].ub,np.float64),(loaded.row_lower_,problem["constraints"].lb,np.float64),
        (loaded.row_upper_,problem["constraints"].ub,np.float64),
        (matrix.start_,A.indptr,np.int32),(matrix.index_,A.indices,np.int32),(matrix.value_,A.data,np.float64)]
    if loaded.num_col_ != A.shape[1] or loaded.num_row_ != A.shape[0] or matrix.format_ != highs_core.MatrixFormat.kColwise:
        raise RuntimeError("backend model shape or sparse format changed")
    if loaded.sense_ != highs_core.ObjSense.kMinimize or loaded.offset_ != 0.0:
        raise RuntimeError("backend objective sense or offset changed")
    for observed_array,expected_array,dtype in checks:
        observed_array = np.asarray(observed_array,dtype=dtype)
        expected_array = np.asarray(expected_array,dtype=dtype)
        if observed_array.shape != expected_array.shape or observed_array.tobytes() != expected_array.tobytes():
            raise RuntimeError("backend model echo differs from original represented problem")
    if [int(v) for v in loaded.integrality_] != problem["integrality"].tolist():
        raise RuntimeError("backend variable integrality changed")
    echoed_options = solver.getOptions()
    if any(getattr(echoed_options,name) != value for name,value in options.items()):
        raise RuntimeError("backend did not preserve the five declared option mappings")
    if any(getattr(echoed_options,name) != value for name,value in observed["preserved_defaults"].items()):
        raise RuntimeError("an undeclared numerical default was changed")
    seed = highs_core.HighsSolution()
    seed.col_value = start.tolist()
    seed_status = solver.setSolution(seed)
    if seed_status != highs_core.HighsStatus.kOk:
        raise RuntimeError("full start submission failed: "+str(seed_status))
    before = solver.getSolution()
    before_valid = bool(before.value_valid)
    before_values = np.asarray(before.col_value,dtype=np.float64).copy()
    if before_values.shape != start.shape or before_values.tobytes() != start.tobytes():
        raise RuntimeError("pre-run stored column values differ from the full submitted start")
    if matrix_identity(problem) != identity:
        raise RuntimeError("original Python problem changed during backend submission")
    if before_run is not None:
        before_run(dict(model_bundle_sha256=identity,full_start_sha256=sha(start.astype("<f8").tobytes()),
            full_start_submission_status=int(seed_status),backend_model_echo_exact=True,options=options))
    cpu,wall = time.process_time(),time.perf_counter()
    run_status = solver.run()
    elapsed_cpu,elapsed_wall = time.process_time()-cpu,time.perf_counter()-wall
    status,info,solution = solver.getModelStatus(),solver.getInfo(),solver.getSolution()
    values = np.asarray(solution.col_value,dtype=np.float64)
    allowed = (highs_core.HighsModelStatus.kOptimal,highs_core.HighsModelStatus.kTimeLimit,
               highs_core.HighsModelStatus.kIterationLimit,highs_core.HighsModelStatus.kSolutionLimit)
    usable = bool(run_status != highs_core.HighsStatus.kError and status in allowed and
        info.valid and info.primal_solution_status == highs_core.kSolutionStatusFeasible and
        solution.value_valid and values.shape == start.shape and np.isfinite(values).all())
    if matrix_identity(problem) != identity:
        raise RuntimeError("original represented problem mutated during solver run")
    nonfinite = []
    def measured(name):
        value = float(getattr(info,name))
        if not math.isfinite(value):
            nonfinite.append(name)
            return None
        return value
    report = dict(schema="wsp27-single-warmstart-backend-run-v1",
        backend=observed,model_bundle_sha256=identity,options=options,
        pass_options_status=int(option_status),pass_model_status=int(model_status),
        set_solution_status=int(seed_status),full_start_submitted=True,
        pre_run_stored_start_equal=True,pre_run_solution_value_valid=before_valid,
        backend_model_echo_exact=True,backend_options_echo_exact=True,
        set_solution_ok_is_not_feasibility_certificate=True,
        run_status=int(run_status),model_status=int(status),
        model_status_text=solver.modelStatusToString(status),info_valid=bool(info.valid),
        primal_solution_status=int(info.primal_solution_status),solution_value_valid=bool(solution.value_valid),
        solver_candidate_available=usable,
        minimized_objective=measured("objective_function_value"),
        numerical_mip_dual_bound=measured("mip_dual_bound"),
        numerical_mip_gap_ratio=measured("mip_gap"),
        numerical_max_primal_infeasibility=measured("max_primal_infeasibility"),
        numerical_max_integrality_violation=measured("max_integrality_violation"),
        mip_node_count=int(info.mip_node_count),nonfinite_info_fields=nonfinite,
        run_cpu_seconds=elapsed_cpu,run_wall_seconds=elapsed_wall,
        scientific_backend_run_calls=1,additional_constraints=0,objective_cutoff_added=False,
        original_matrix_unchanged=True,formal_global_optimality_certificate=False)
    return values if usable else None,report



