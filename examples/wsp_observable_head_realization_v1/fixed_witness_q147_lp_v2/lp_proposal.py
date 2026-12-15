"""One numeric LP proposal with pinned HiGHS model/options readback.

Discarded tiny coefficients and rounded RHS affect only the numeric proposal.
They are never substituted into the original exact certificate or candidate gate.
"""
from fractions import Fraction as F
import math,time
from capture_io import need
from physical_words import WORK_R

def run(data,rows,np,c,check):
    from scipy.sparse import csr_matrix
    import highs_adapter_v2 as adapter
    need(adapter.RUN_CALLS==0,"one pinned h.run only")
    m=len(rows);need(0<m<=75330,"bounded row count")
    capacity=sum(49*(int(r.target in (1,2,3))+int(r.competitor in (1,2,3)))+1 for r in rows)
    need(capacity<=7457670,"bounded proposed nonzeros")
    values=np.empty(capacity,dtype=np.float64)
    indices=np.empty(capacity,dtype=np.int32)
    starts=np.empty(m+1,dtype=np.int32)
    lower=np.empty(m,dtype=np.float64)
    position=0;dropped=0;original_nonzero=0;dropped_rows=0
    threshold=adapter.OPTIONS["small_matrix_value"]
    for i,row in enumerate(rows):
        if i%256==0:check()
        starts[i]=position;row_dropped=False
        for action,sign in ((row.target,1.0),(row.competitor,-1.0)):
            if action not in (1,2,3):continue
            for j,x in enumerate(data["H"][row.flat]):
                v=sign*float(x)
                if v==0.0:continue
                original_nonzero+=1
                if abs(v)<=threshold:
                    dropped+=1;row_dropped=True;continue
                indices[position]=(action-1)*49+j;values[position]=v;position+=1
        indices[position]=147;values[position]=-1.0;position+=1
        lower[i]=float(-row.m)
        need(math.isfinite(float(lower[i])),"finite nearest-word proposal RHS")
        dropped_rows+=int(row_dropped)
        c["numeric_LP_rows_constructed"]+=1
    starts[m]=position
    matrix=csr_matrix((values[:position],indices[:position],starts),shape=(m,148)).tocsc()
    del values,indices,starts
    cost=np.zeros(148,dtype=np.float64);cost[-1]=-1.0
    radius=float(WORK_R)
    col_lo=np.r_[np.full(147,-radius),-np.inf]
    col_hi=np.r_[np.full(147,radius),1.0]
    check()
    c["LP_API_calls_started"]+=1
    try:
        answer=adapter.solve(cost,matrix,lower,col_lo,col_hi,identity_hessian=False)
        c["LP_API_calls_returned"]+=1
    finally:
        c["actual_HiGHS_h_run_attempts"]=adapter.RUN_CALLS
    need(adapter.RUN_CALLS==1 and answer["run_calls"]==1,"single actual LP")
    proposal={"matrix_shape":[m,148],"numeric_nonzeros":int(matrix.nnz),
        "original_exact_nonzero_H_coefficients":original_nonzero,
        "explicitly_discarded_nonzero_coefficients":dropped,
        "rows_with_discarded_coefficients":dropped_rows,
        "discard_threshold":threshold,"RHS_rounding":"nearest binary64 of original -m",
        "no_numeric_proposal_outer_relaxation_claim":True,
        "original_exact_H_and_RHS_retained_for_certification":True,
        "row_scaling":None,"Q_score_scale":1,"uniform_t_in_every_variable_row":True,
        "time_limit_seconds":adapter.OPTIONS["time_limit"]}
    return answer,proposal
