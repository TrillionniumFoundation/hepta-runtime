"""General lower-row offset in a max-min LP; original QP checks are unchanged."""
from fractions import Fraction as F
import numpy as np
import certificates_v2 as prior

record=prior.record
rational=prior.rational
exact_rows=prior.exact_rows
dot=prior.dot
primal=prior.primal
qp_bound=prior.qp_bound
serialized_delta=prior.serialized_delta


def lp_upper(protection,target,target_margin,original_protection_lower,row_dual,radius=F(1)):
    nr,ne=protection.shape[0],target.shape[0]
    if protection.shape[1]!=target.shape[1] or len(target_margin)!=ne:
        raise ValueError('LP matrix/target dimension mismatch')
    if len(original_protection_lower)!=nr or len(row_dual)!=nr+ne:
        raise ValueError('LP retained RHS/multiplier dimension mismatch')
    if any(not isinstance(x,F) for x in list(target_margin)+list(original_protection_lower)):
        raise TypeError('Original exact Fraction margins and lower bounds required')
    if not np.isfinite(np.asarray(row_dual,dtype=float)).all():raise ValueError('Nonfinite multiplier')
    rho=rational(radius)
    if rho<0:raise ValueError('Negative radius')
    nu=[max(F(0),rational(x)) for x in row_dual[:nr]]
    lam=[max(F(0),rational(x)) for x in row_dual[nr:]]
    total=sum(lam,F(0))
    if not total:return dict(valid=False,reason='No positive target multiplier')
    nu=[v/total for v in nu];lam=[v/total for v in lam]
    q=[F(0)]*target.shape[1]
    for matrix,multipliers in ((protection,nu),(target,lam)):
        for row,v in zip(exact_rows(matrix),multipliers):
            if v:
                for j,a in row:q[j]+=v*a
    beta=sum((v*m for v,m in zip(lam,target_margin)),F(0))
    offset=-sum((v*b for v,b in zip(nu,original_protection_lower)),F(0))
    box=rho*sum(map(abs,q),F(0))
    return dict(valid=True,upper_bound=record(beta+offset+box),
        target_term=record(beta),retention_rhs_term=record(offset),box_support_term=record(box),
        lambda_sum=record(sum(lam,F(0))),exact=True,
        target_multipliers=[record(v) for v in lam],retention_multipliers=[record(v) for v in nu],
        original_rhs_contract='Direct assembled exact retention lower; never solver-rounded RHS',
        domain_scope='Closed exact-affine label domain only; not every machine-only label edit')
