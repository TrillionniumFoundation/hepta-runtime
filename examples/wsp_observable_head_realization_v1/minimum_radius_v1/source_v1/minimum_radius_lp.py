"""One minimum-radius numeric proposal; approximate coefficients are not certificates."""
import math
from fractions import Fraction as F
from capture_io import need
TAU=F(1,65536)
def solve(data,np,c,check):
    from scipy.sparse import csr_matrix
    import highs_adapter_v2 as a
    need(a.RUN_CALLS==0,"new request has exactly one h.run")
    rows=data["rows"];m=len(rows)
    cap=sum(49*(int(r.target in (1,2,3))+int(r.competitor in (1,2,3))) for r in rows)+588
    need(m==18655 and cap<=1828778,"frozen minimum-radius matrix extent")
    v=np.empty(cap);j=np.empty(cap,dtype=np.int32);starts=np.empty(m+295,dtype=np.int32)
    lo=np.empty(m+294);pos=0;dropped=0
    for i,r in enumerate(rows):
        if i%256==0:check()
        starts[i]=pos
        for action,sign in ((r.target,1),(r.competitor,-1)):
            if action not in (1,2,3):continue
            for k,x in enumerate(data["H"][r.flat]):
                z=sign*float(x)
                if z==0:continue
                if abs(z)<=a.OPTIONS["small_matrix_value"]:dropped+=1;continue
                j[pos]=(action-1)*49+k;v[pos]=z;pos+=1
        lo[i]=float(TAU-r.m);need(math.isfinite(float(lo[i])),"finite rounded proposal RHS")
        c["numeric_original_rows_built"]+=1
    for k in range(147):
        for sign in (-1.0,1.0):
            i=m+2*k+int(sign==1.0);starts[i]=pos
            j[pos]=k;v[pos]=sign;pos+=1
            j[pos]=147;v[pos]=1.0;pos+=1
            lo[i]=0.0;c["numeric_box_rows_built"]+=1
    starts[m+294]=pos
    mat=csr_matrix((v[:pos],j[:pos],starts),shape=(m+294,148)).tocsc()
    del v,j,starts
    cost=np.zeros(148);cost[147]=1.0
    lower=np.full(148,-np.inf);lower[147]=0.0;upper=np.full(148,np.inf)
    check();c["LP_API_calls_started"]+=1
    try:answer=a.solve(cost,mat,lo,lower,upper,identity_hessian=False);c["LP_API_calls_returned"]+=1
    finally:c["actual_HiGHS_h_run_attempts"]=a.RUN_CALLS
    need(a.RUN_CALLS==1,"single new minimum-radius LP")
    return answer,{"shape":[m+294,148],"nonzeros":int(mat.nnz),"discarded_nonzero_H_coefficients":dropped,
        "RHS":"nearest F64 of retained original exact tau-m; proposal only",
        "matrix_scale":None,"numeric_outer_relaxation_claim":False,"old_radius_cap_enforced":False,
        "one_run_time_limit_seconds":a.OPTIONS["time_limit"]}
