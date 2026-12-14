"""V2 enforces dimensions and original rational RHS; no solver-based proofs."""
from fractions import Fraction as F
import math
import numpy as np
import certificates as v1

record=v1.record
rational=v1.rational
exact_rows=v1.exact_rows
dot=v1.dot
serialized_delta=v1.serialized_delta


def _dimensions(matrix, lower, col_lower, col_upper):
    m,n=matrix.shape
    if len(lower)!=m or len(col_lower)!=n or len(col_upper)!=n:
        raise ValueError('Certificate dimension mismatch')
    if any(not isinstance(q,F) for q in lower):
        raise TypeError('Original exact Fraction RHS is required; not solver-rounded RHS')
    for lo,hi in zip(col_lower,col_upper):
        if math.isnan(lo) or math.isnan(hi) or lo>hi or lo==math.inf or hi==-math.inf:
            raise ValueError('Invalid certificate column bounds')


def primal(matrix, original_lower, x, col_lower, col_upper):
    _dimensions(matrix,original_lower,col_lower,col_upper)
    if len(x)!=matrix.shape[1]: raise ValueError('Primal dimension mismatch')
    if not np.isfinite(np.asarray(x,dtype=float)).all():
        raise ValueError('Non-finite primal point')
    return v1.primal(matrix,original_lower,x,col_lower,col_upper)


def qp_bound(matrix, original_lower, c, col_lower, col_upper, row_dual, col_dual, x=None):
    _dimensions(matrix,original_lower,col_lower,col_upper)
    m,n=matrix.shape
    if len(c)!=n or len(row_dual)!=m or len(col_dual)!=n or (x is not None and len(x)!=n):
        raise ValueError('QP certificate vector dimension mismatch')
    if not np.isfinite(np.asarray(list(c)+list(row_dual)+list(col_dual),dtype=float)).all():
        raise ValueError('Non-finite cost/multiplier')
    out=v1.qp_bound(matrix,original_lower,c,col_lower,col_upper,row_dual,col_dual,x)
    if 'gap_certifies_optimality' in out:
        feasible=out.pop('gap_certifies_optimality')
        gap=F(int(out['gap']['numerator']),int(out['gap']['denominator']))
        out['gap_is_suboptimality_upper_bound']=bool(feasible and gap>=0)
        out['exact_optimum_certified']=bool(feasible and gap==0)
    out['rhs_contract']='caller supplied original unrounded Fraction RHS'
    return out


def lp_upper(protection,target,target_margin,row_dual,radius=F(1)):
    if protection.shape[1]!=target.shape[1] or len(target_margin)!=target.shape[0]:
        raise ValueError('LP matrix/RHS dimension mismatch')
    if len(row_dual)!=protection.shape[0]+target.shape[0]:
        raise ValueError('LP multiplier dimension mismatch')
    if any(not isinstance(x,F) for x in target_margin):
        raise TypeError('Original exact Fraction target margins required')
    if not np.isfinite(np.asarray(row_dual,dtype=float)).all():
        raise ValueError('Non-finite multipliers')
    if rational(radius)<0: raise ValueError('Negative radius')
    return v1.lp_upper(protection,target,target_margin,row_dual,radius)
