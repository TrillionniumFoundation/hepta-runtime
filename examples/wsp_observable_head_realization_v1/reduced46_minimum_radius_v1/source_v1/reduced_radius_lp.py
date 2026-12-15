"""One tiny numerical minimum-radius proposal on the fixed audited subset."""
import math
from fractions import Fraction as F
from capture_io import need
TAU=F(1,65536)
def solve(data,np,counts,check,stage,intent):
    from scipy.sparse import csc_matrix
    import highs_adapter_reduced as adapter
    need(adapter.RUN_CALLS==0,"at most one fresh HiGHS run")
    stage("numeric_modules_loaded");check()
    rows=data["rows"];need(len(rows)==46,"fixed reduced row count")
    matrix=np.zeros((340,148),dtype=np.float64);lower=np.zeros(340,dtype=np.float64)
    dropped=0
    for i,r in enumerate(rows):
        check()
        for action,sign in ((r.target,1),(r.competitor,-1)):
            if action not in (1,2,3):continue
            for k,value in enumerate(data["H"][r.flat]):
                value=sign*float(value)
                if value and abs(value)<=adapter.OPTIONS["small_matrix_value"]:dropped+=1;continue
                matrix[i,(action-1)*49+k]=value
        lower[i]=float(TAU-r.m);need(math.isfinite(float(lower[i])),"finite rounded proposal RHS")
        counts["numeric_selected_rows_built"]+=1
    for k in range(147):
        for offset,sign in enumerate((-1.0,1.0)):
            i=46+2*k+offset;matrix[i,k]=sign;matrix[i,147]=1.0
            counts["numeric_box_rows_built"]+=1
    need(matrix.nbytes==402560,"fixed dense numeric payload")
    sparse=csc_matrix(matrix);sparse.eliminate_zeros()
    need(sparse.shape==(340,148) and sparse.nnz<=5096,"frozen reduced shape/nonzero bound")
    cost=np.zeros(148);cost[147]=1.0
    col_lower=np.full(148,-np.inf);col_lower[147]=0.0;col_upper=np.full(148,np.inf)
    descriptor={"shape":[340,148],"dense_payload_bytes":int(matrix.nbytes),"nonzeros":int(sparse.nnz),
                "discarded_nonzero_coefficients":dropped,"LP_seconds":10.0,
                "exact_RHS_used_by_certificate":True,"numeric_rows_are_not_certificate":True,
                "numeric_primal_is_not_a_full_problem_candidate":True}
    stage("matrix_built");check();intent(descriptor)
    counts["LP_API_calls_started"]+=1
    try:
        result=adapter.solve(cost,sparse,lower,col_lower,col_upper,identity_hessian=False)
        counts["LP_API_calls_returned"]+=1
    finally:counts["actual_HiGHS_h_run_attempts"]=adapter.RUN_CALLS
    need(adapter.RUN_CALLS==1 and adapter.OPTIONS["time_limit"]==10.0,"one bounded reduced solve")
    stage("solver_returned")
    return result,descriptor
